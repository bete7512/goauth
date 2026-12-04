package services

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"

	"github.com/bete7512/goauth/internal/modules/graphql/schema"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
)

func (s *graphQLService) Execute(ctx context.Context, outer *http.Request, header http.Header, req *Request) (response *Response, authErr *types.GoAuthError) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if recovered == http.ErrAbortHandler {
				panic(recovered)
			}
			s.logger.Error("graphql: execution failed", "error", fmt.Sprint(recovered))
			response, authErr = requestError(types.ErrInternalError, "internal error"), nil
		}
	}()

	if len(req.Query) > s.limits.MaxQueryBytes {
		return requestError(types.ErrGraphQLLimitExceeded, fmt.Sprintf("the query is longer than %d bytes", s.limits.MaxQueryBytes)), nil
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Name: "query", Input: req.Query}, s.limits.MaxTokens)
	if err != nil {
		return fromParser(types.ErrGraphQLParseFailed, err), nil
	}
	if refused := checkShape(doc, s.limits); refused != nil {
		return refused, nil
	}
	if errs := validator.ValidateWithRules(s.schema, doc, s.rules); len(errs) > 0 {
		return fromParser(types.ErrGraphQLValidationFailed, errs), nil
	}
	operation, refused := selectOperation(doc, req.OperationName)
	if refused != nil {
		return refused, nil
	}
	root := s.schema.Query
	limit := s.limits.MaxQueryFields
	if operation.Operation == ast.Mutation {
		root, limit = s.schema.Mutation, s.limits.MaxMutationFields
	}
	if root == nil {
		return requestError(types.ErrGraphQLValidationFailed, fmt.Sprintf("the schema has no %s type", operation.Operation)), nil
	}
	vars, err := validator.VariableValues(s.schema, operation, req.Variables)
	if err != nil {
		return fromParser(types.ErrGraphQLValidationFailed, err), nil
	}

	e := &execution{service: s, ctx: ctx, outer: outer, header: header, doc: doc, vars: vars}
	fields := e.collect(root, operation.SelectionSet)
	calls := 0
	for _, group := range fields {
		if _, routed := s.model.Fields[group.fields[0].Name]; routed {
			calls++
		}
	}
	if calls > limit {
		return requestError(types.ErrGraphQLLimitExceeded, fmt.Sprintf("a %s may call at most %d routes; this one calls %d", operation.Operation, limit, calls)), nil
	}
	data := e.executeRoot(root, fields)
	return &Response{Data: data, Executed: true, Errors: e.errors}, nil
}

// selectOperation picks the operation to run: the one named, or the only
// one.
func selectOperation(doc *ast.QueryDocument, name string) (*ast.OperationDefinition, *Response) {
	if name == "" {
		if len(doc.Operations) != 1 {
			return nil, requestError(types.ErrGraphQLBadRequest, "the document has several operations; name the one to run with operationName")
		}
		return doc.Operations[0], nil
	}
	if operation := doc.Operations.ForName(name); operation != nil {
		return operation, nil
	}
	return nil, requestError(types.ErrGraphQLBadRequest, fmt.Sprintf("the document has no operation named %q", name))
}

// execution is the state of one request.
type execution struct {
	service *graphQLService
	ctx     context.Context
	outer   *http.Request
	header  http.Header
	doc     *ast.QueryDocument
	vars    map[string]any
	errors  []*Error
	dropped bool
}

func (e *execution) fail(err *Error, path []any) {
	if len(e.errors) >= maxErrors {
		e.dropped = true
		return
	}
	err.Path = append([]any(nil), path...)
	e.errors = append(e.errors, err)
}

// group is the fields of a selection set that share a response key.
type group struct {
	key    string
	fields []*ast.Field
}

// collect gathers the fields a selection set selects on an object type, in
// order, applying @skip and @include and expanding fragments.
func (e *execution) collect(object *ast.Definition, set ast.SelectionSet) []*group {
	var groups []*group
	index := map[string]*group{}
	visited := map[string]bool{}
	var walk func(ast.SelectionSet)
	walk = func(set ast.SelectionSet) {
		for _, selection := range set {
			switch typed := selection.(type) {
			case *ast.Field:
				if !e.included(typed.Directives) {
					continue
				}
				key := typed.Alias
				if key == "" {
					key = typed.Name
				}
				if existing, ok := index[key]; ok {
					existing.fields = append(existing.fields, typed)
					continue
				}
				created := &group{key: key, fields: []*ast.Field{typed}}
				index[key] = created
				groups = append(groups, created)
			case *ast.InlineFragment:
				if !e.included(typed.Directives) || (typed.TypeCondition != "" && typed.TypeCondition != object.Name) {
					continue
				}
				walk(typed.SelectionSet)
			case *ast.FragmentSpread:
				if !e.included(typed.Directives) || visited[typed.Name] {
					continue
				}
				visited[typed.Name] = true
				fragment := e.doc.Fragments.ForName(typed.Name)
				if fragment == nil || fragment.TypeCondition != object.Name {
					continue
				}
				walk(fragment.SelectionSet)
			}
		}
	}
	walk(set)
	return groups
}

// included evaluates @skip and @include.
func (e *execution) included(directives ast.DirectiveList) bool {
	for _, directive := range directives {
		if directive.Name != "skip" && directive.Name != "include" {
			continue
		}
		argument := directive.Arguments.ForName("if")
		if argument == nil {
			continue
		}
		value, err := argument.Value.Value(e.vars)
		condition, ok := value.(bool)
		if err != nil || !ok {
			continue
		}
		if directive.Name == "skip" && condition || directive.Name == "include" && !condition {
			return false
		}
	}
	return true
}

// merged is the selection set of every field in a group, as GraphQL merges
// fields that share a response key.
func merged(fields []*ast.Field) ast.SelectionSet {
	if len(fields) == 1 {
		return fields[0].SelectionSet
	}
	var set ast.SelectionSet
	for _, field := range fields {
		set = append(set, field.SelectionSet...)
	}
	return set
}

func (e *execution) executeRoot(root *ast.Definition, groups []*group) *orderedMap {
	out := &orderedMap{}
	for _, g := range groups {
		field := g.fields[0]
		path := []any{g.key}
		switch field.Name {
		case "__typename":
			out.set(g.key, root.Name)
			continue
		case "__schema", "__type":
			value, _ := e.introspect(field, path)
			out.set(g.key, value)
			continue
		}
		routed, ok := e.service.model.Fields[field.Name]
		definition := root.Fields.ForName(field.Name)
		if !ok || definition == nil {
			if field.Name == "_empty" {
				out.set(g.key, nil)
				continue
			}
			e.fail(newError(types.ErrGraphQLValidationFailed, fmt.Sprintf("unknown field %q", field.Name)), path)
			out.set(g.key, nil)
			continue
		}
		if err := e.ctx.Err(); err != nil {
			e.fail(newError(types.ErrGraphQLRouteFailed, "the request was canceled"), path)
			out.set(g.key, nil)
			continue
		}
		raw, failure := e.dispatch(routed, field)
		if failure != nil {
			e.fail(failure, path)
			out.set(g.key, nil)
			continue
		}
		value, _ := e.complete(definition.Type, g.fields, raw, path)
		out.set(g.key, value)
	}
	return out
}

// resolver is an object the executor resolves field by field rather than
// reading from a route's JSON answer: the introspection types.
type resolver interface {
	resolve(field string, args map[string]any) any
}

// complete turns a resolved value into the response value for typ and the
// selections of fields. ok is false when the value is null where typ does
// not allow null; the caller must then null its own position.
func (e *execution) complete(typ *ast.Type, fields []*ast.Field, value any, path []any) (any, bool) {
	if value == nil {
		if typ.NonNull {
			e.fail(newError(types.ErrGraphQLResultInvalid, "a non-null field is null"), path)
			return nil, false
		}
		return nil, true
	}
	if typ.Elem != nil {
		items, ok := value.([]any)
		if !ok {
			e.fail(newError(types.ErrGraphQLResultInvalid, fmt.Sprintf("the route answered %s where the schema has a list", describeJSON(value))), path)
			return nil, !typ.NonNull
		}
		out := make([]any, len(items))
		for i, item := range items {
			completed, ok := e.complete(typ.Elem, fields, item, append(path, i))
			if !ok {
				return nil, !typ.NonNull
			}
			out[i] = completed
		}
		return out, true
	}
	definition := e.service.schema.Types[typ.NamedType]
	if definition == nil {
		e.fail(newError(types.ErrGraphQLResultInvalid, "unknown type "+typ.NamedType), path)
		return nil, !typ.NonNull
	}
	switch definition.Kind {
	case ast.Scalar:
		coerced, err := coerceScalar(definition.Name, value)
		if err != nil {
			e.fail(newError(types.ErrGraphQLResultInvalid, err.Error()), path)
			return nil, !typ.NonNull
		}
		return coerced, true
	case ast.Enum:
		name, ok := value.(string)
		if !ok || definition.EnumValues.ForName(name) == nil {
			e.fail(newError(types.ErrGraphQLResultInvalid, fmt.Sprintf("%v is not a value of %s", value, definition.Name)), path)
			return nil, !typ.NonNull
		}
		return name, true
	case ast.Object:
		return e.completeObject(definition, typ, fields, value, path)
	}
	e.fail(newError(types.ErrGraphQLResultInvalid, "unsupported type "+definition.Name), path)
	return nil, !typ.NonNull
}

func (e *execution) completeObject(definition *ast.Definition, typ *ast.Type, fields []*ast.Field, value any, path []any) (any, bool) {
	jsonObject, isJSON := value.(map[string]any)
	source, isResolver := value.(resolver)
	if !isJSON && !isResolver {
		e.fail(newError(types.ErrGraphQLResultInvalid, fmt.Sprintf("the route answered %s where the schema has an object", describeJSON(value))), path)
		return nil, !typ.NonNull
	}
	names := e.service.model.Objects[definition.Name]
	out := &orderedMap{}
	for _, g := range e.collect(definition, merged(fields)) {
		field := g.fields[0]
		fieldPath := append(append([]any(nil), path...), g.key)
		if field.Name == "__typename" {
			out.set(g.key, definition.Name)
			continue
		}
		fieldDefinition := definition.Fields.ForName(field.Name)
		if fieldDefinition == nil {
			out.set(g.key, nil)
			continue
		}
		var raw any
		if isJSON {
			property := field.Name
			if mapped, ok := names[field.Name]; ok {
				property = mapped
			}
			raw = jsonObject[property]
		} else {
			args, failure := e.arguments(fieldDefinition.Arguments, field)
			if failure != nil {
				e.fail(failure, fieldPath)
				return nil, !typ.NonNull
			}
			raw = source.resolve(field.Name, args)
		}
		completed, ok := e.complete(fieldDefinition.Type, g.fields, raw, fieldPath)
		if !ok {
			return nil, !typ.NonNull
		}
		out.set(g.key, completed)
	}
	return out, true
}

// arguments evaluates a field's arguments. An argument that is absent, or
// given as a variable the request did not supply, is left out, so that
// "absent" and "null" stay distinct.
func (e *execution) arguments(definitions ast.ArgumentDefinitionList, field *ast.Field) (map[string]any, *Error) {
	out := map[string]any{}
	for _, definition := range definitions {
		argument := field.Arguments.ForName(definition.Name)
		if argument == nil {
			if definition.DefaultValue != nil {
				value, err := definition.DefaultValue.Value(nil)
				if err != nil {
					return nil, newError(types.ErrGraphQLInvalidArgument, err.Error())
				}
				out[definition.Name] = value
			}
			continue
		}
		if argument.Value.Kind == ast.Variable {
			if _, supplied := e.vars[argument.Value.Raw]; !supplied {
				continue
			}
		}
		value, err := argument.Value.Value(e.vars)
		if err != nil {
			return nil, newError(types.ErrGraphQLInvalidArgument, fmt.Sprintf("argument %s: %v", definition.Name, err))
		}
		out[definition.Name] = value
	}
	return out, nil
}

// coerceScalar checks a JSON value against a scalar and returns the value to
// write. A route answering a value of another type is an error for that
// field, not a guess.
func coerceScalar(name string, value any) (any, error) {
	switch name {
	case schema.ScalarJSON:
		return value, nil
	case "String", "ID":
		if text, ok := value.(string); ok {
			return text, nil
		}
	case "Boolean":
		if flag, ok := value.(bool); ok {
			return flag, nil
		}
	case "Int":
		if number, ok := toFloat(value); ok && number == math.Trunc(number) && number >= math.MinInt32 && number <= math.MaxInt32 {
			return int64(number), nil
		}
	case "Float":
		if number, ok := toFloat(value); ok && !math.IsInf(number, 0) && !math.IsNaN(number) {
			return number, nil
		}
	}
	return nil, fmt.Errorf("the route answered %s where the schema has %s", describeJSON(value), name)
}

func toFloat(value any) (float64, bool) {
	switch typed := value.(type) {
	case json.Number:
		number, err := typed.Float64()
		return number, err == nil
	case float64:
		return typed, true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	}
	return 0, false
}

func describeJSON(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case json.Number, float64, int, int64:
		return "a number"
	case []any:
		return "a list"
	case map[string]any:
		return "an object"
	}
	return "a value"
}

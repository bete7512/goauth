package services

import (
	"sort"

	"github.com/bete7512/goauth/pkg/types"

	"github.com/vektah/gqlparser/v2/ast"
)

// introspect answers __schema and __type. Validation refuses both when
// introspection is off; the check here keeps that true whatever the rules.
func (e *execution) introspect(field *ast.Field, path []any) (any, bool) {
	if !e.service.introspection {
		e.fail(newError(types.ErrGraphQLValidationFailed, "introspection is disabled"), path)
		return nil, true
	}
	s := e.service.schema
	if field.Name == "__schema" {
		return e.complete(&ast.Type{NamedType: "__Schema", NonNull: true}, []*ast.Field{field}, &schemaResolver{s}, path)
	}
	args, failure := e.arguments(ast.ArgumentDefinitionList{{Name: "name", Type: ast.NonNullNamedType("String", nil)}}, field)
	if failure != nil {
		e.fail(failure, path)
		return nil, true
	}
	name, _ := args["name"].(string)
	definition := s.Types[name]
	if definition == nil {
		return nil, true
	}
	return e.complete(&ast.Type{NamedType: "__Type"}, []*ast.Field{field}, &typeResolver{s: s, def: definition}, path)
}

func includeDeprecated(args map[string]any) bool {
	flag, _ := args["includeDeprecated"].(bool)
	return flag
}

func deprecation(directives ast.DirectiveList) (bool, any) {
	directive := directives.ForName("deprecated")
	if directive == nil {
		return false, nil
	}
	if reason := directive.Arguments.ForName("reason"); reason != nil && reason.Value != nil {
		return true, reason.Value.Raw
	}
	return true, "No longer supported"
}

func optional(text string) any {
	if text == "" {
		return nil
	}
	return text
}

type schemaResolver struct{ s *ast.Schema }

func (r *schemaResolver) resolve(field string, _ map[string]any) any {
	switch field {
	case "description":
		return optional(r.s.Description)
	case "types":
		names := make([]string, 0, len(r.s.Types))
		for name := range r.s.Types {
			names = append(names, name)
		}
		sort.Strings(names)
		out := make([]any, len(names))
		for i, name := range names {
			out[i] = &typeResolver{s: r.s, def: r.s.Types[name]}
		}
		return out
	case "queryType":
		return r.named(r.s.Query)
	case "mutationType":
		return r.named(r.s.Mutation)
	case "subscriptionType":
		return r.named(r.s.Subscription)
	case "directives":
		names := make([]string, 0, len(r.s.Directives))
		for name := range r.s.Directives {
			names = append(names, name)
		}
		sort.Strings(names)
		out := make([]any, len(names))
		for i, name := range names {
			out[i] = &directiveResolver{s: r.s, def: r.s.Directives[name]}
		}
		return out
	}
	return nil
}

func (r *schemaResolver) named(definition *ast.Definition) any {
	if definition == nil {
		return nil
	}
	return &typeResolver{s: r.s, def: definition}
}

// typeResolver is a named type (def set) or a wrapping type (wrapped set).
type typeResolver struct {
	s       *ast.Schema
	def     *ast.Definition
	wrapped *ast.Type
}

func typeOf(s *ast.Schema, typ *ast.Type) *typeResolver {
	if typ.NonNull || typ.Elem != nil {
		return &typeResolver{s: s, wrapped: typ}
	}
	return &typeResolver{s: s, def: s.Types[typ.NamedType]}
}

func (r *typeResolver) resolve(field string, args map[string]any) any {
	if r.wrapped != nil {
		switch field {
		case "kind":
			if r.wrapped.NonNull {
				return "NON_NULL"
			}
			return "LIST"
		case "ofType":
			inner := *r.wrapped
			if inner.NonNull {
				inner.NonNull = false
				return typeOf(r.s, &inner)
			}
			return typeOf(r.s, r.wrapped.Elem)
		}
		return nil
	}
	if r.def == nil {
		return nil
	}
	switch field {
	case "kind":
		return string(r.def.Kind)
	case "name":
		return r.def.Name
	case "description":
		return optional(r.def.Description)
	case "specifiedByURL":
		if directive := r.def.Directives.ForName("specifiedBy"); directive != nil {
			if url := directive.Arguments.ForName("url"); url != nil && url.Value != nil {
				return url.Value.Raw
			}
		}
		return nil
	case "isOneOf":
		if r.def.Kind != ast.InputObject {
			return nil
		}
		return r.def.Directives.ForName("oneOf") != nil
	case "fields":
		if r.def.Kind != ast.Object && r.def.Kind != ast.Interface {
			return nil
		}
		out := []any{}
		for _, definition := range r.def.Fields {
			if len(definition.Name) > 1 && definition.Name[:2] == "__" {
				continue
			}
			if deprecated, _ := deprecation(definition.Directives); deprecated && !includeDeprecated(args) {
				continue
			}
			out = append(out, &fieldResolver{s: r.s, def: definition})
		}
		return out
	case "inputFields":
		if r.def.Kind != ast.InputObject {
			return nil
		}
		out := []any{}
		for _, definition := range r.def.Fields {
			if deprecated, _ := deprecation(definition.Directives); deprecated && !includeDeprecated(args) {
				continue
			}
			out = append(out, &inputValueResolver{s: r.s, name: definition.Name, description: definition.Description, typ: definition.Type, def: definition.DefaultValue, directives: definition.Directives})
		}
		return out
	case "interfaces":
		if r.def.Kind != ast.Object && r.def.Kind != ast.Interface {
			return nil
		}
		out := []any{}
		for _, name := range r.def.Interfaces {
			out = append(out, &typeResolver{s: r.s, def: r.s.Types[name]})
		}
		return out
	case "possibleTypes":
		if r.def.Kind != ast.Interface && r.def.Kind != ast.Union {
			return nil
		}
		out := []any{}
		for _, possible := range r.s.GetPossibleTypes(r.def) {
			out = append(out, &typeResolver{s: r.s, def: possible})
		}
		return out
	case "enumValues":
		if r.def.Kind != ast.Enum {
			return nil
		}
		out := []any{}
		for _, value := range r.def.EnumValues {
			deprecated, reason := deprecation(value.Directives)
			if deprecated && !includeDeprecated(args) {
				continue
			}
			out = append(out, &enumValueResolver{value: value, deprecated: deprecated, reason: reason})
		}
		return out
	}
	return nil
}

type fieldResolver struct {
	s   *ast.Schema
	def *ast.FieldDefinition
}

func (r *fieldResolver) resolve(field string, args map[string]any) any {
	switch field {
	case "name":
		return r.def.Name
	case "description":
		return optional(r.def.Description)
	case "args":
		out := []any{}
		for _, argument := range r.def.Arguments {
			if deprecated, _ := deprecation(argument.Directives); deprecated && !includeDeprecated(args) {
				continue
			}
			out = append(out, &inputValueResolver{s: r.s, name: argument.Name, description: argument.Description, typ: argument.Type, def: argument.DefaultValue, directives: argument.Directives})
		}
		return out
	case "type":
		return typeOf(r.s, r.def.Type)
	case "isDeprecated":
		deprecated, _ := deprecation(r.def.Directives)
		return deprecated
	case "deprecationReason":
		_, reason := deprecation(r.def.Directives)
		return reason
	}
	return nil
}

type inputValueResolver struct {
	s           *ast.Schema
	name        string
	description string
	typ         *ast.Type
	def         *ast.Value
	directives  ast.DirectiveList
}

func (r *inputValueResolver) resolve(field string, _ map[string]any) any {
	switch field {
	case "name":
		return r.name
	case "description":
		return optional(r.description)
	case "type":
		return typeOf(r.s, r.typ)
	case "defaultValue":
		if r.def == nil {
			return nil
		}
		return r.def.String()
	case "isDeprecated":
		deprecated, _ := deprecation(r.directives)
		return deprecated
	case "deprecationReason":
		_, reason := deprecation(r.directives)
		return reason
	}
	return nil
}

type enumValueResolver struct {
	value      *ast.EnumValueDefinition
	deprecated bool
	reason     any
}

func (r *enumValueResolver) resolve(field string, _ map[string]any) any {
	switch field {
	case "name":
		return r.value.Name
	case "description":
		return optional(r.value.Description)
	case "isDeprecated":
		return r.deprecated
	case "deprecationReason":
		return r.reason
	}
	return nil
}

type directiveResolver struct {
	s   *ast.Schema
	def *ast.DirectiveDefinition
}

func (r *directiveResolver) resolve(field string, args map[string]any) any {
	switch field {
	case "name":
		return r.def.Name
	case "description":
		return optional(r.def.Description)
	case "isRepeatable":
		return r.def.IsRepeatable
	case "locations":
		out := make([]any, len(r.def.Locations))
		for i, location := range r.def.Locations {
			out[i] = string(location)
		}
		return out
	case "args":
		out := []any{}
		for _, argument := range r.def.Arguments {
			if deprecated, _ := deprecation(argument.Directives); deprecated && !includeDeprecated(args) {
				continue
			}
			out = append(out, &inputValueResolver{s: r.s, name: argument.Name, description: argument.Description, typ: argument.Type, def: argument.DefaultValue, directives: argument.Directives})
		}
		return out
	}
	return nil
}

// Package schema builds the GraphQL schema the graphql module serves from
// the application's route table and OpenAPI document.
//
// Every eligible route becomes one root field: a GET route a Query field,
// any other method a Mutation field. Its arguments are the route's path and
// query parameters and, when it takes a JSON body, an "input" argument. Its
// type is the route's success response, unwrapped from GoAuth's
// {"data": ..., "message": ...} envelope. Types are generated from the
// document's schemas, keeping JSON property names as field names.
//
// The package is pure: it reads a document and a route list and returns a
// Model, so it is tested without HTTP.
package schema

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/bete7512/goauth/internal/docs/openapi"
)

// ScalarJSON is the scalar for values the document leaves free-form: objects
// without declared properties, schemas the builder does not translate, and
// responses without a schema. It carries any JSON value.
const ScalarJSON = "JSON"

// maxSchemaDepth bounds how deeply the builder follows nested inline
// schemas, so a malformed document cannot recurse without end.
const maxSchemaDepth = 32

// Route is one route offered to the builder.
type Route struct {
	// Name is the route name ("core.login").
	Name string
	// Method is the HTTP method.
	Method string
	// Path is the path the route is mounted at, BasePath included.
	Path string
	// SpecPath is the path the OpenAPI document addresses: Path without
	// BasePath unless the route is absolute.
	SpecPath string
}

// Options choose which routes the schema offers and what they are called.
type Options struct {
	// Include, when not empty, offers only routes matching one of these
	// patterns.
	Include []string
	// Exclude removes routes matching one of these patterns. It wins over
	// Include.
	Exclude []string
	// Names renames root fields: route name → field name.
	Names map[string]string
	// Match reports whether a route name matches a pattern.
	Match func(pattern, route string) bool
}

// Model is the built schema: its SDL and what the executor needs to map
// GraphQL back onto the routes.
type Model struct {
	// SDL is the schema in GraphQL's schema definition language.
	SDL string
	// Fields are the root fields by name.
	Fields map[string]*Field
	// Objects maps each output type's GraphQL field names to the JSON
	// property names they read.
	Objects map[string]map[string]string
	// Inputs maps each input type's GraphQL field names to the JSON property
	// names they write.
	Inputs map[string]map[string]string
	// Skipped lists the routes that are not offered and why, for the
	// module's log.
	Skipped []Skipped
}

// Field is one root field.
type Field struct {
	// Name is the GraphQL field name.
	Name string
	// Route, Method and Path identify the route the field calls. Path is
	// the mounted path, with "{name}" for each path parameter.
	Route, Method, Path string
	// Mutation reports whether the field is on Mutation rather than Query.
	Mutation bool
	// Args are the field's arguments in the order the SDL declares them.
	Args []Arg
	// Envelope reports that the route answers GoAuth's envelope and the
	// field's value is its "data".
	Envelope bool
	// Empty reports that the route's success answer carries no data; the
	// field is a Boolean that is true when the route succeeds.
	Empty bool
}

// Where an argument goes in the request.
const (
	InPath  = "path"
	InQuery = "query"
	InBody  = "body"
)

// Arg is one argument of a root field.
type Arg struct {
	// Name is the GraphQL argument name.
	Name string
	// Param is the path or query parameter name; empty for the body.
	Param string
	// In is InPath, InQuery or InBody.
	In string
}

// Skipped is a route the schema does not offer.
type Skipped struct {
	Route  string
	Reason string
}

// alwaysExcluded are routes that are never offered: the module's own route,
// the console's pages and the OpenAPI document routes.
var alwaysExcluded = []string{"graphql.*", "ui.*", "openapi.*"}

// protocolRoutes are endpoints other servers call in a standard's wire
// format (OpenID Connect discovery, key sets, the token and UserInfo
// endpoints, SAML). They are not API calls a GraphQL client makes, so they
// are not offered even when their answers are JSON.
var protocolRoutes = []string{
	"core.jwks",
	"idp.discovery", "idp.jwks", "idp.authorize", "idp.token", "idp.userinfo", "idp.userinfo.post",
	"saml.*",
}

// Build builds the schema for routes from doc.
func Build(doc *openapi.Document, routes []Route, opts Options) (*Model, error) {
	b := &builder{
		doc:      doc,
		opts:     opts,
		taken:    map[string]bool{},
		seen:     map[string]string{},
		outputs:  map[string]*object{},
		inputs:   map[string]*object{},
		model:    &Model{Fields: map[string]*Field{}, Objects: map[string]map[string]string{}, Inputs: map[string]map[string]string{}},
		rootByID: map[string]string{},
	}
	for name := range reservedTypes {
		b.taken[name] = true
	}
	for route := range opts.Names {
		if !validName(opts.Names[route]) {
			return nil, fmt.Errorf("graphql: Names gives route %s the field name %q, which is not a GraphQL name", route, opts.Names[route])
		}
	}

	sorted := append([]Route(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, route := range sorted {
		if err := b.route(route); err != nil {
			return nil, err
		}
	}
	b.model.SDL = b.sdl()
	for name, object := range b.outputs {
		fields := map[string]string{}
		for _, field := range object.fields {
			fields[field.name] = field.json
		}
		b.model.Objects[name] = fields
	}
	for name, object := range b.inputs {
		fields := map[string]string{}
		for _, field := range object.fields {
			fields[field.name] = field.json
		}
		b.model.Inputs[name] = fields
	}
	return b.model, nil
}

type builder struct {
	doc   *openapi.Document
	opts  Options
	model *Model

	// taken holds every type name in use; seen maps a component or inline
	// schema to the type made for it ("out:CoreUserDTO" → "CoreUserDTO").
	taken   map[string]bool
	seen    map[string]string
	outputs map[string]*object
	inputs  map[string]*object

	queries, mutations []*rootField
	rootByID           map[string]string
}

type object struct {
	name, description string
	fields            []member
}

type member struct {
	name, json, typ, description string
	deprecated                   bool
}

type rootField struct {
	field       *Field
	args        []member
	typ         string
	description string
	deprecated  bool
}

func (b *builder) matches(patterns []string, route string) bool {
	for _, pattern := range patterns {
		if b.opts.Match != nil && b.opts.Match(pattern, route) || pattern == route {
			return true
		}
		// "module.*" matches without a Match function too, so that the
		// routes that are never offered stay excluded whatever the caller
		// passes.
		if prefix, ok := strings.CutSuffix(pattern, "*"); ok && strings.HasSuffix(prefix, ".") && strings.HasPrefix(route, prefix) {
			return true
		}
	}
	return false
}

func (b *builder) skip(route, format string, args ...any) {
	b.model.Skipped = append(b.model.Skipped, Skipped{Route: route, Reason: fmt.Sprintf(format, args...)})
}

func (b *builder) route(route Route) error {
	if b.matches(alwaysExcluded, route.Name) {
		return nil
	}
	if len(b.opts.Include) > 0 && !b.matches(b.opts.Include, route.Name) {
		return nil
	}
	if b.matches(protocolRoutes, route.Name) {
		b.skip(route.Name, "a protocol endpoint other servers call, not an API call")
		return nil
	}
	if b.matches(b.opts.Exclude, route.Name) {
		b.skip(route.Name, "excluded")
		return nil
	}
	op := b.doc.Operation(route.Method, route.SpecPath)
	if op == nil {
		b.skip(route.Name, "the OpenAPI document has no operation for %s %s", route.Method, route.SpecPath)
		return nil
	}
	if strings.Contains(route.Path, "...}") {
		b.skip(route.Name, "its path has a wildcard parameter")
		return nil
	}
	for status := range op.Responses() {
		if strings.HasPrefix(status, "3") {
			b.skip(route.Name, "it redirects the browser (%s), so it is a browser flow, not an API call", status)
			return nil
		}
	}

	name := b.opts.Names[route.Name]
	if name == "" {
		name = FieldName(route.Name)
	}
	if name == "" {
		b.skip(route.Name, "no GraphQL name can be made from the route name; set one in Names")
		return nil
	}
	if other, exists := b.rootByID[name]; exists {
		return fmt.Errorf("graphql: routes %s and %s both become the field %q; rename one with GraphQLModuleConfig.Names", other, route.Name, name)
	}

	field := &Field{Name: name, Route: route.Name, Method: route.Method, Path: route.Path, Mutation: route.Method != http.MethodGet}
	root := &rootField{field: field, description: describe(op, route), deprecated: op.Deprecated()}

	// The result.
	status, body, ok := op.Success()
	switch {
	case !ok:
		b.skip(route.Name, "the OpenAPI document declares no success response")
		return nil
	case status == http.StatusNoContent || !body.Declared || len(body.MediaTypes) == 0:
		field.Empty, root.typ = true, "Boolean"
	case !body.HasJSON():
		b.skip(route.Name, "it answers %s, not JSON", strings.Join(body.MediaTypes, ", "))
		return nil
	case body.JSON == nil:
		root.typ = ScalarJSON
	default:
		resolved, _ := b.doc.Schema(body.JSON)
		properties, _ := resolved["properties"].(map[string]any)
		switch {
		case resolved != nil && isEnvelope(properties) && properties["data"] != nil:
			field.Envelope = true
			data, _ := properties["data"].(map[string]any)
			root.typ = b.output(data, upperFirst(name)+"Result", 0)
		case resolved != nil && isEnvelope(properties):
			field.Empty, root.typ = true, "Boolean"
		default:
			root.typ = b.output(body.JSON, upperFirst(name)+"Result", 0)
		}
	}

	// The arguments: path parameters, query parameters, then the body.
	declared := map[string]openapi.Parameter{}
	for _, parameter := range op.Parameters() {
		declared[parameter.In+":"+parameter.Name] = parameter
	}
	used := map[string]bool{}
	for _, param := range openapi.PathParameters(route.Path) {
		argName := propertyName(param)
		if argName == "" || used[argName] {
			b.skip(route.Name, "path parameter {%s} has no usable GraphQL name", param)
			return nil
		}
		typ := "String"
		description := ""
		if parameter, ok := declared["path:"+param]; ok {
			description = parameter.Description
			if t := b.scalarParam(parameter.Schema); t != "" {
				typ = t
			}
		}
		used[argName] = true
		field.Args = append(field.Args, Arg{Name: argName, Param: param, In: InPath})
		root.args = append(root.args, member{name: argName, typ: typ + "!", description: description})
	}
	var queryParams []openapi.Parameter
	for _, parameter := range op.Parameters() {
		if parameter.In == "query" {
			queryParams = append(queryParams, parameter)
		}
	}
	sort.Slice(queryParams, func(i, j int) bool { return queryParams[i].Name < queryParams[j].Name })
	for _, parameter := range queryParams {
		argName := propertyName(parameter.Name)
		if argName == "" || used[argName] {
			b.skip(route.Name, "query parameter %q has no usable GraphQL name", parameter.Name)
			return nil
		}
		typ := b.queryParam(parameter.Schema)
		if typ == "" {
			b.skip(route.Name, "query parameter %q is not a scalar or a list of scalars", parameter.Name)
			return nil
		}
		if parameter.Required {
			typ += "!"
		}
		used[argName] = true
		field.Args = append(field.Args, Arg{Name: argName, Param: parameter.Name, In: InQuery})
		root.args = append(root.args, member{name: argName, typ: typ, description: parameter.Description})
	}
	if route.Method != http.MethodGet {
		request := op.RequestBody()
		if request.Declared && len(request.MediaTypes) > 0 && !request.HasJSON() {
			b.skip(route.Name, "it takes %s bodies, not JSON", strings.Join(request.MediaTypes, ", "))
			return nil
		}
		if request.Declared && request.HasJSON() {
			argName := "input"
			if used[argName] {
				argName = "body"
			}
			if used[argName] {
				b.skip(route.Name, "its parameters leave no name for the body argument")
				return nil
			}
			typ := ScalarJSON
			if request.JSON != nil {
				typ = b.input(request.JSON, upperFirst(name)+"Input", 0)
			}
			if request.Required {
				typ += "!"
			}
			field.Args = append(field.Args, Arg{Name: argName, In: InBody})
			root.args = append(root.args, member{name: argName, typ: typ, description: "The JSON request body."})
		}
	}

	b.rootByID[name] = route.Name
	b.model.Fields[name] = field
	if field.Mutation {
		b.mutations = append(b.mutations, root)
	} else {
		b.queries = append(b.queries, root)
	}
	return nil
}

func describe(op *openapi.Operation, route Route) string {
	summary := strings.TrimSpace(op.Summary())
	where := fmt.Sprintf("Calls %s %s (route %s).", route.Method, route.Path, route.Name)
	if summary == "" {
		return where
	}
	if !strings.HasSuffix(summary, ".") {
		summary += "."
	}
	return summary + " " + where
}

// isEnvelope reports whether an object's properties are GoAuth's response
// envelope: "data" and "message" and nothing else.
func isEnvelope(properties map[string]any) bool {
	if len(properties) == 0 {
		return false
	}
	for name := range properties {
		if name != "data" && name != "message" {
			return false
		}
	}
	return true
}

func schemaType(schema map[string]any) string {
	typ, _ := schema["type"].(string)
	if typ == "" {
		if _, ok := schema["properties"]; ok {
			return "object"
		}
		if _, ok := schema["items"]; ok {
			return "array"
		}
	}
	return typ
}

func scalarFor(typ string) string {
	switch typ {
	case "string":
		return "String"
	case "integer":
		return "Int"
	case "number":
		return "Float"
	case "boolean":
		return "Boolean"
	}
	return ""
}

func (b *builder) scalarParam(node map[string]any) string {
	schema, _ := b.doc.Schema(node)
	if schema == nil {
		return ""
	}
	return scalarFor(schemaType(schema))
}

// queryParam returns the type of a query parameter: a scalar or a list of
// scalars. It returns "" for anything else.
func (b *builder) queryParam(node map[string]any) string {
	schema, _ := b.doc.Schema(node)
	if schema == nil {
		return "String"
	}
	if schemaType(schema) == "array" {
		items, _ := schema["items"].(map[string]any)
		item, _ := b.doc.Schema(items)
		if scalar := scalarFor(schemaType(item)); scalar != "" {
			return "[" + scalar + "!]"
		}
		return ""
	}
	if schemaType(schema) == "" {
		return "String"
	}
	return scalarFor(schemaType(schema))
}

func properties(schema map[string]any) []string {
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func required(schema map[string]any) map[string]bool {
	out := map[string]bool{}
	list, _ := schema["required"].([]any)
	for _, raw := range list {
		if name, ok := raw.(string); ok {
			out[name] = true
		}
	}
	return out
}

func description(schema map[string]any) string {
	text, _ := schema["description"].(string)
	if values, ok := schema["enum"].([]any); ok && len(values) > 0 {
		quoted := make([]string, 0, len(values))
		for _, value := range values {
			quoted = append(quoted, fmt.Sprintf("%q", fmt.Sprint(value)))
		}
		suffix := "One of " + strings.Join(quoted, ", ") + "."
		if text == "" {
			return suffix
		}
		return strings.TrimSpace(text) + " " + suffix
	}
	return strings.TrimSpace(text)
}

// claim reserves a type name, adding a number when it is taken.
func (b *builder) claim(name string) string {
	if !b.taken[name] {
		b.taken[name] = true
		return name
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s%d", name, i)
		if !b.taken[candidate] {
			b.taken[candidate] = true
			return candidate
		}
	}
}

// output returns the type reference for a response schema.
func (b *builder) output(node map[string]any, context string, depth int) string {
	if node == nil || depth > maxSchemaDepth {
		return ScalarJSON
	}
	schema, component := b.doc.Schema(node)
	if schema == nil || schema["oneOf"] != nil || schema["anyOf"] != nil {
		return ScalarJSON
	}
	switch typ := schemaType(schema); typ {
	case "array":
		items, _ := schema["items"].(map[string]any)
		if items == nil {
			return "[" + ScalarJSON + "]"
		}
		return "[" + b.output(items, context+"Item", depth+1) + "]"
	case "object":
		names := properties(schema)
		if len(names) == 0 {
			return ScalarJSON
		}
		key := "out:inline:" + context
		base := context
		if component != "" {
			key, base = "out:"+component, collapse(component)
		}
		if existing, ok := b.seen[key]; ok {
			return existing
		}
		name := b.claim(typeName(base))
		b.seen[key] = name
		obj := &object{name: name, description: description(schema)}
		b.outputs[name] = obj
		props, _ := schema["properties"].(map[string]any)
		usedNames := map[string]bool{}
		for _, prop := range names {
			fieldName := propertyName(prop)
			if fieldName == "" || usedNames[fieldName] {
				continue
			}
			usedNames[fieldName] = true
			propNode, _ := props[prop].(map[string]any)
			propSchema, _ := b.doc.Schema(propNode)
			deprecated, _ := propSchema["deprecated"].(bool)
			obj.fields = append(obj.fields, member{
				name: fieldName, json: prop, deprecated: deprecated,
				typ:         b.output(propNode, name+pascal(prop), depth+1),
				description: description(propSchema),
			})
		}
		if len(obj.fields) == 0 {
			delete(b.outputs, name)
			b.seen[key] = ScalarJSON
			return ScalarJSON
		}
		return name
	default:
		if scalar := scalarFor(typ); scalar != "" {
			return scalar
		}
		return ScalarJSON
	}
}

// input returns the type reference for a request schema, without the
// trailing "!" its own requiredness adds.
func (b *builder) input(node map[string]any, context string, depth int) string {
	if node == nil || depth > maxSchemaDepth {
		return ScalarJSON
	}
	schema, component := b.doc.Schema(node)
	if schema == nil || schema["oneOf"] != nil || schema["anyOf"] != nil {
		return ScalarJSON
	}
	switch typ := schemaType(schema); typ {
	case "array":
		items, _ := schema["items"].(map[string]any)
		if items == nil {
			return "[" + ScalarJSON + "]"
		}
		return "[" + b.input(items, strings.TrimSuffix(context, "Input")+"ItemInput", depth+1) + "]"
	case "object":
		names := properties(schema)
		if len(names) == 0 {
			return ScalarJSON
		}
		key := "in:inline:" + context
		base := context
		if component != "" {
			key, base = "in:"+component, collapse(component)+"Input"
		}
		if existing, ok := b.seen[key]; ok {
			return existing
		}
		name := b.claim(typeName(base))
		b.seen[key] = name
		obj := &object{name: name, description: description(schema)}
		b.inputs[name] = obj
		props, _ := schema["properties"].(map[string]any)
		requiredNames := required(schema)
		usedNames := map[string]bool{}
		for _, prop := range names {
			fieldName := propertyName(prop)
			if fieldName == "" || usedNames[fieldName] {
				continue
			}
			usedNames[fieldName] = true
			propNode, _ := props[prop].(map[string]any)
			propSchema, _ := b.doc.Schema(propNode)
			fieldType := b.input(propNode, strings.TrimSuffix(name, "Input")+pascal(prop)+"Input", depth+1)
			if nullable, _ := propSchema["nullable"].(bool); requiredNames[prop] && !nullable {
				fieldType += "!"
			}
			obj.fields = append(obj.fields, member{name: fieldName, json: prop, typ: fieldType, description: description(propSchema)})
		}
		if len(obj.fields) == 0 {
			delete(b.inputs, name)
			b.seen[key] = ScalarJSON
			return ScalarJSON
		}
		return name
	default:
		if scalar := scalarFor(typ); scalar != "" {
			return scalar
		}
		return ScalarJSON
	}
}

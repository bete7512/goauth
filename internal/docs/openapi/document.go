package openapi

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Document is a parsed OpenAPI document with the lookups its consumers need:
// an operation by method and path, and schemas with their references
// followed. It is read-only after ParseDocument and safe for concurrent use.
//
// It understands the part of OpenAPI 3.0 the module specs use. It is not a
// general validator: a construct it does not know is reported as "no schema"
// by the accessors rather than guessed at.
type Document struct {
	root map[string]any
	ops  map[string]*Operation
}

// Operation is one method of one path.
type Operation struct {
	// Method is upper case; Path is the path as the document writes it.
	Method, Path string

	doc  *Document
	node map[string]any
	item map[string]any
}

// Parameter is a path, query or header parameter of an operation.
type Parameter struct {
	Name        string
	In          string // "path", "query", "header" or "cookie"
	Required    bool
	Description string
	Schema      map[string]any
}

// Body is a request or response body: the media types it is declared with
// and, when one of them is JSON, that schema.
type Body struct {
	// Declared reports that the document describes a body at all.
	Declared bool
	// MediaTypes are the declared media types, sorted.
	MediaTypes []string
	// JSON is the schema declared for application/json, nil when there is
	// none.
	JSON map[string]any
	// Required is the requestBody's "required"; false for responses.
	Required bool
}

// HasJSON reports whether the body is declared with application/json.
func (b Body) HasJSON() bool {
	for _, mediaType := range b.MediaTypes {
		if mediaType == "application/json" {
			return true
		}
	}
	return false
}

// maxRefDepth bounds how many references Deref follows, so a document whose
// references form a loop cannot hang its reader.
const maxRefDepth = 32

// ParseDocument parses a YAML or JSON OpenAPI document.
func ParseDocument(spec []byte) (*Document, error) {
	root := map[string]any{}
	if err := yaml.Unmarshal(spec, &root); err != nil {
		return nil, fmt.Errorf("parse OpenAPI document: %w", err)
	}
	doc := &Document{root: root, ops: map[string]*Operation{}}
	paths, _ := root["paths"].(map[string]any)
	for path, raw := range paths {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for method, rawOp := range item {
			upper := strings.ToUpper(method)
			switch upper {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				continue
			}
			node, ok := rawOp.(map[string]any)
			if !ok {
				continue
			}
			key := upper + " " + NormalizePath(path)
			if previous, exists := doc.ops[key]; exists {
				return nil, fmt.Errorf("OpenAPI paths %s and %s describe the same operation", previous.Path, path)
			}
			doc.ops[key] = &Operation{Method: upper, Path: path, doc: doc, node: node, item: item}
		}
	}
	return doc, nil
}

// NormalizePath replaces every path parameter with "{}" and drops a trailing
// slash, so that "/users/{id}" and "/users/{userId}/" name the same path.
func NormalizePath(path string) string {
	var b strings.Builder
	depth := 0
	for _, r := range path {
		switch {
		case r == '{':
			if depth == 0 {
				b.WriteString("{}")
			}
			depth++
		case r == '}':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 1 {
		out = strings.TrimRight(out, "/")
	}
	return out
}

// PathParameters returns the names of a path's parameters in order.
func PathParameters(path string) []string {
	var names []string
	for {
		open := strings.IndexByte(path, '{')
		if open < 0 {
			return names
		}
		end := strings.IndexByte(path[open:], '}')
		if end < 0 {
			return names
		}
		name := strings.TrimSuffix(path[open+1:open+end], "...")
		names = append(names, name)
		path = path[open+end+1:]
	}
}

// Operation returns the operation for a method and path, nil when the
// document has none. Parameter names in the path are not compared.
func (d *Document) Operation(method, path string) *Operation {
	return d.ops[strings.ToUpper(method)+" "+NormalizePath(path)]
}

// Operations returns every operation, ordered by path then method.
func (d *Document) Operations() []*Operation {
	out := make([]*Operation, 0, len(d.ops))
	for _, op := range d.ops {
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// Deref follows "$ref" until it reaches a node that is not a reference. The
// second result is the name of the last component it passed through
// ("CoreUserDTO" for "#/components/schemas/CoreUserDTO"), empty when node was
// not a reference. A reference that cannot be followed yields nil.
func (d *Document) Deref(node map[string]any) (map[string]any, string) {
	name := ""
	for i := 0; i < maxRefDepth; i++ {
		ref, ok := node["$ref"].(string)
		if !ok {
			return node, name
		}
		target, targetName := d.lookup(ref)
		if target == nil {
			return nil, ""
		}
		node, name = target, targetName
	}
	return nil, ""
}

func (d *Document) lookup(ref string) (map[string]any, string) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, ""
	}
	var current any = d.root
	name := ""
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		object, ok := current.(map[string]any)
		if !ok {
			return nil, ""
		}
		current, ok = object[part]
		if !ok {
			return nil, ""
		}
		name = part
	}
	node, _ := current.(map[string]any)
	return node, name
}

// Schema returns a schema with its reference followed and its "allOf" parts
// folded into one object schema, and the component name it came from. It
// returns nil for a missing schema or a reference that cannot be followed.
func (d *Document) Schema(node map[string]any) (map[string]any, string) {
	return d.schema(node, 0)
}

func (d *Document) schema(node map[string]any, depth int) (map[string]any, string) {
	if node == nil || depth > maxRefDepth {
		return nil, ""
	}
	resolved, name := d.Deref(node)
	if resolved == nil {
		return nil, ""
	}
	parts, ok := resolved["allOf"].([]any)
	if !ok {
		return resolved, name
	}
	merged := map[string]any{}
	for key, value := range resolved {
		if key != "allOf" && key != "properties" && key != "required" {
			merged[key] = value
		}
	}
	properties := map[string]any{}
	var required []any
	collect := func(schema map[string]any) {
		for key, value := range schema {
			switch key {
			case "properties":
				if props, ok := value.(map[string]any); ok {
					for prop, propSchema := range props {
						properties[prop] = propSchema
					}
				}
			case "required":
				if list, ok := value.([]any); ok {
					required = append(required, list...)
				}
			default:
				if _, exists := merged[key]; !exists {
					merged[key] = value
				}
			}
		}
	}
	for _, raw := range parts {
		part, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		schema, _ := d.schema(part, depth+1)
		if schema == nil {
			return nil, ""
		}
		collect(schema)
	}
	collect(map[string]any{"properties": resolved["properties"], "required": resolved["required"]})
	if len(properties) > 0 {
		merged["properties"] = properties
		if _, ok := merged["type"]; !ok {
			merged["type"] = "object"
		}
	}
	if len(required) > 0 {
		merged["required"] = required
	}
	return merged, name
}

// Summary is the operation's one-line summary, or its description when it
// has no summary.
func (o *Operation) Summary() string {
	if summary, _ := o.node["summary"].(string); summary != "" {
		return summary
	}
	description, _ := o.node["description"].(string)
	return description
}

// Deprecated reports whether the document marks the operation deprecated.
func (o *Operation) Deprecated() bool {
	deprecated, _ := o.node["deprecated"].(bool)
	return deprecated
}

// Parameters returns the operation's parameters: those of its path, then its
// own, an operation's parameter replacing a path's of the same name and
// location.
func (o *Operation) Parameters() []Parameter {
	var out []Parameter
	index := map[string]int{}
	add := func(raw any) {
		list, _ := raw.([]any)
		for _, entry := range list {
			node, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			node, _ = o.doc.Deref(node)
			if node == nil {
				continue
			}
			parameter := Parameter{}
			parameter.Name, _ = node["name"].(string)
			parameter.In, _ = node["in"].(string)
			parameter.Required, _ = node["required"].(bool)
			parameter.Description, _ = node["description"].(string)
			parameter.Schema, _ = node["schema"].(map[string]any)
			if parameter.Name == "" || parameter.In == "" {
				continue
			}
			key := parameter.In + ":" + parameter.Name
			if at, exists := index[key]; exists {
				out[at] = parameter
				continue
			}
			index[key] = len(out)
			out = append(out, parameter)
		}
	}
	add(o.item["parameters"])
	add(o.node["parameters"])
	return out
}

// RequestBody returns the operation's request body.
func (o *Operation) RequestBody() Body {
	node, ok := o.node["requestBody"].(map[string]any)
	if !ok {
		return Body{}
	}
	node, _ = o.doc.Deref(node)
	if node == nil {
		return Body{}
	}
	body := o.doc.body(node)
	body.Required, _ = node["required"].(bool)
	return body
}

// Responses returns the operation's responses by status code as the document
// writes it ("200", "2XX", "default").
func (o *Operation) Responses() map[string]Body {
	out := map[string]Body{}
	responses, _ := o.node["responses"].(map[string]any)
	for status, raw := range responses {
		node, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		node, _ = o.doc.Deref(node)
		if node == nil {
			continue
		}
		out[status] = o.doc.body(node)
	}
	return out
}

// Response returns the response the document declares for a status code:
// the exact code, then its class ("2XX"), then "default".
func (o *Operation) Response(status int) (Body, bool) {
	responses := o.Responses()
	for _, key := range []string{fmt.Sprint(status), fmt.Sprintf("%dXX", status/100), "default"} {
		if body, ok := responses[key]; ok {
			return body, true
		}
	}
	return Body{}, false
}

// Success returns the operation's declared success response: its lowest 2xx
// status and that body. The boolean is false when no 2xx response is
// declared.
func (o *Operation) Success() (int, Body, bool) {
	best := 0
	var body Body
	for status, candidate := range o.Responses() {
		code := 0
		if _, err := fmt.Sscanf(status, "%d", &code); err != nil || len(status) != 3 {
			continue
		}
		if code < 200 || code > 299 {
			continue
		}
		if best == 0 || code < best {
			best, body = code, candidate
		}
	}
	return best, body, best != 0
}

func (d *Document) body(node map[string]any) Body {
	body := Body{Declared: true}
	content, _ := node["content"].(map[string]any)
	for mediaType, raw := range content {
		body.MediaTypes = append(body.MediaTypes, mediaType)
		if mediaType != "application/json" {
			continue
		}
		media, _ := raw.(map[string]any)
		body.JSON, _ = media["schema"].(map[string]any)
	}
	sort.Strings(body.MediaTypes)
	return body
}

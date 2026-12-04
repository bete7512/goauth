package schema

import (
	"encoding/json"
	"sort"
	"strings"
)

// sdl writes the schema in the schema definition language. Output is
// deterministic: root fields in route-name order, types by name.
func (b *builder) sdl() string {
	var out strings.Builder
	out.WriteString(`"""Any JSON value: an object, array, string, number, boolean or null."""` + "\n")
	out.WriteString("scalar " + ScalarJSON + "\n\n")

	out.WriteString(`"""Operations that read: each field calls one GET route."""` + "\n")
	out.WriteString("type Query {\n")
	if len(b.queries) == 0 {
		out.WriteString("  " + quote("Always null. A schema needs a query type, and no read route is offered.") + "\n")
		out.WriteString("  _empty: Boolean\n")
	}
	for _, root := range b.queries {
		writeRoot(&out, root)
	}
	out.WriteString("}\n")
	if len(b.mutations) > 0 {
		out.WriteString("\n" + `"""Operations that change something: each field calls one route."""` + "\n")
		out.WriteString("type Mutation {\n")
		for _, root := range b.mutations {
			writeRoot(&out, root)
		}
		out.WriteString("}\n")
	}

	for _, name := range sortedKeys(b.outputs) {
		writeObject(&out, "type", b.outputs[name])
	}
	for _, name := range sortedKeys(b.inputs) {
		writeObject(&out, "input", b.inputs[name])
	}
	return out.String()
}

func sortedKeys(objects map[string]*object) []string {
	names := make([]string, 0, len(objects))
	for name := range objects {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func writeRoot(out *strings.Builder, root *rootField) {
	if root.description != "" {
		out.WriteString("  " + quote(root.description) + "\n")
	}
	out.WriteString("  " + root.field.Name)
	if len(root.args) > 0 {
		out.WriteString("(")
		for i, arg := range root.args {
			if i > 0 {
				out.WriteString(", ")
			}
			if arg.description != "" {
				out.WriteString(quote(arg.description) + " ")
			}
			out.WriteString(arg.name + ": " + arg.typ)
		}
		out.WriteString(")")
	}
	out.WriteString(": " + root.typ)
	if root.deprecated {
		out.WriteString(" @deprecated")
	}
	out.WriteString("\n")
}

func writeObject(out *strings.Builder, keyword string, obj *object) {
	out.WriteString("\n")
	if obj.description != "" {
		out.WriteString(quote(obj.description) + "\n")
	}
	out.WriteString(keyword + " " + obj.name + " {\n")
	for _, field := range obj.fields {
		if field.description != "" {
			out.WriteString("  " + quote(field.description) + "\n")
		}
		out.WriteString("  " + field.name + ": " + field.typ)
		if field.deprecated {
			out.WriteString(" @deprecated")
		}
		out.WriteString("\n")
	}
	out.WriteString("}\n")
}

// quote writes s as a GraphQL string. GraphQL's string escapes are a subset
// of JSON's that covers everything json.Marshal emits, so its output is a
// valid GraphQL string with the same value.
func quote(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	encoded, _ := json.Marshal(s)
	return string(encoded)
}

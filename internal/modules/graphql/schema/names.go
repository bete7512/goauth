package schema

import (
	"strings"
	"unicode"
)

// reservedTypes are names a generated type may not take: the root types,
// the built-in scalars and the scalar the module adds.
var reservedTypes = map[string]bool{
	"Query": true, "Mutation": true, "Subscription": true,
	"String": true, "Int": true, "Float": true, "Boolean": true, "ID": true,
	ScalarJSON: true,
}

// validName reports whether s is a GraphQL name that is not reserved for
// introspection.
func validName(s string) bool {
	if s == "" || strings.HasPrefix(s, "__") {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// words splits a route name, property or component name on everything that
// is not a letter or digit: "org.members.list" → [org members list],
// "change_password" → [change password], "deleteAll" → [deleteAll].
func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r >= unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// pascal joins the words of s with each word's first letter upper case.
func pascal(s string) string {
	var b strings.Builder
	for _, w := range words(s) {
		b.WriteString(upperFirst(w))
	}
	return b.String()
}

// FieldName derives a root field name from a route name: the words of the
// name in camel case, without the "core." prefix every core route carries:
// "core.login" → "login", "org.members.list" → "orgMembersList",
// "twofactor.verify-login" → "twofactorVerifyLogin". It returns "" when no
// valid name results.
func FieldName(route string) string {
	route = strings.TrimPrefix(route, "core.")
	name := lowerFirst(pascal(route))
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		name = "_" + name
	}
	if !validName(name) {
		return ""
	}
	return name
}

// propertyName turns a JSON property name into a GraphQL field name. JSON
// names that are already valid are kept as they are, so that a query
// selects the same names the JSON API answers with.
func propertyName(json string) string {
	if validName(json) {
		return json
	}
	var b strings.Builder
	for _, r := range json {
		if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	name := strings.TrimLeft(b.String(), "_")
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		name = "_" + name
	}
	if !validName(name) {
		return ""
	}
	return name
}

// typeName turns a component name or a generated context name into a type
// name.
func typeName(s string) string {
	name := pascal(s)
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		name = "T" + name
	}
	if !validName(name) {
		return "Object"
	}
	return name
}

// collapse removes a doubled prefix from a component name. The merged
// document prefixes each module's components with the module's name, so the
// invitation module's "Invitation" becomes "InvitationInvitation" and the
// twofactor module's "TwoFactorStatusResponse" becomes
// "TwofactorTwoFactorStatusResponse". The second copy is kept:
// "Invitation", "TwoFactorStatusResponse".
func collapse(name string) string {
	for i := 2; 2*i <= len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' && strings.EqualFold(name[:i], name[i:2*i]) {
			return name[i:]
		}
	}
	return name
}

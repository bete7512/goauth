package services

import (
	"fmt"

	"github.com/bete7512/goauth/pkg/types"
	"github.com/vektah/gqlparser/v2/ast"
)

// shape is what a selection set costs once its fragments are expanded:
// how deeply it nests and how many fields it selects.
type shape struct {
	depth, fields int
}

// measurer computes shapes on a parsed document before validation, so that a
// document whose fragments expand to an enormous selection ("fragment
// bomb") is refused before validation, whose cost grows with that
// expansion, runs. Each fragment is measured once and its shape reused,
// which keeps the work linear in the document; field counts saturate just
// above the limit, so the numbers cannot overflow however the fragments
// multiply.
type measurer struct {
	fragments map[string]*ast.FragmentDefinition
	memo      map[string]shape
	visiting  map[string]bool
	cap       int
	cycle     string
}

func (m *measurer) add(a, b int) int {
	if a+b > m.cap {
		return m.cap
	}
	return a + b
}

func (m *measurer) selectionSet(set ast.SelectionSet) shape {
	var out shape
	for _, selection := range set {
		var inner shape
		nested := 0
		switch typed := selection.(type) {
		case *ast.Field:
			inner = m.selectionSet(typed.SelectionSet)
			out.fields = m.add(out.fields, 1)
			nested = 1
		case *ast.InlineFragment:
			inner = m.selectionSet(typed.SelectionSet)
		case *ast.FragmentSpread:
			inner = m.fragment(typed.Name)
		}
		out.fields = m.add(out.fields, inner.fields)
		if inner.depth+nested > out.depth {
			out.depth = inner.depth + nested
		}
	}
	return out
}

func (m *measurer) fragment(name string) shape {
	if known, ok := m.memo[name]; ok {
		return known
	}
	definition, ok := m.fragments[name]
	if !ok {
		// Validation reports the unknown fragment.
		return shape{}
	}
	if m.visiting[name] {
		// Validation reports the cycle; stop here so that measuring ends.
		if m.cycle == "" {
			m.cycle = name
		}
		return shape{}
	}
	m.visiting[name] = true
	measured := m.selectionSet(definition.SelectionSet)
	delete(m.visiting, name)
	m.memo[name] = measured
	return measured
}

// checkShape refuses a document any of whose operations or fragments nests
// deeper than MaxDepth or selects more than MaxFields fields.
func checkShape(doc *ast.QueryDocument, limits Limits) *Response {
	m := &measurer{
		fragments: map[string]*ast.FragmentDefinition{},
		memo:      map[string]shape{},
		visiting:  map[string]bool{},
		cap:       limits.MaxFields + 1,
	}
	for _, fragment := range doc.Fragments {
		if _, exists := m.fragments[fragment.Name]; !exists {
			m.fragments[fragment.Name] = fragment
		}
	}
	check := func(measured shape) *Response {
		if measured.depth > limits.MaxDepth {
			return requestError(types.ErrGraphQLLimitExceeded, fmt.Sprintf("the query nests deeper than %d levels", limits.MaxDepth))
		}
		if measured.fields > limits.MaxFields {
			return requestError(types.ErrGraphQLLimitExceeded, fmt.Sprintf("the query selects more than %d fields once its fragments are expanded", limits.MaxFields))
		}
		return nil
	}
	for _, operation := range doc.Operations {
		if refused := check(m.selectionSet(operation.SelectionSet)); refused != nil {
			return refused
		}
	}
	for _, fragment := range doc.Fragments {
		if refused := check(m.fragment(fragment.Name)); refused != nil {
			return refused
		}
	}
	if m.cycle != "" {
		return requestError(types.ErrGraphQLValidationFailed, fmt.Sprintf("fragment %q spreads itself", m.cycle))
	}
	return nil
}

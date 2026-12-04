// Package services executes GraphQL requests against GoAuth's routes.
//
// A request is checked in stages, each cheap enough to run before the next:
// its size, then parsing with a token limit, then the nesting depth and the
// number of fields once fragments are expanded, then validation against the
// schema, then the number of routes the operation would call. Only then are
// routes called, one field at a time, each through config.RouteTable.Serve
// so that it runs with that route's own middleware, rate limits and checks.
package services

//go:generate mockgen -destination=../../../mocks/mock_graphql_service.go -package=mocks github.com/bete7512/goauth/internal/modules/graphql/services GraphQLService

import (
	"context"
	"fmt"
	"net/http"

	"github.com/bete7512/goauth/internal/modules/graphql/schema"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/validator/core"
	"github.com/vektah/gqlparser/v2/validator/rules"
)

// GraphQLService runs GraphQL requests.
type GraphQLService interface {
	// Execute runs one request on behalf of outer, the HTTP request that
	// carries it. Cookies the called routes set are added to header. Every
	// outcome is a Response, errors included; the error return is only for
	// a service that cannot run at all.
	Execute(ctx context.Context, outer *http.Request, header http.Header, req *Request) (*Response, *types.GoAuthError)
	// SDL returns the schema the service runs.
	SDL() string
}

// Request is a GraphQL request as the endpoint decoded it.
type Request struct {
	Query         string
	OperationName string
	// Variables are decoded by encoding/json into any: numbers are float64.
	// Do not decode them as json.Number, whose kind the validator takes for
	// a string.
	Variables map[string]any
}

// Limits bound the work one request may cause.
type Limits struct {
	MaxQueryBytes     int
	MaxTokens         int
	MaxDepth          int
	MaxFields         int
	MaxQueryFields    int
	MaxMutationFields int
	MaxResponseBytes  int
}

// maxErrors is how many errors one response reports. A list whose items all
// fail would otherwise answer one error per item.
const maxErrors = 50

type graphQLService struct {
	schema        *ast.Schema
	model         *schema.Model
	table         config.RouteTable
	limits        Limits
	introspection bool
	rules         *rules.Rules
	logger        types.Logger
}

var _ GraphQLService = (*graphQLService)(nil)

// NewGraphQLService loads the model's schema and returns a service that runs
// requests against it through table.
func NewGraphQLService(table config.RouteTable, model *schema.Model, limits Limits, introspection bool, logger types.Logger) (*graphQLService, error) {
	loaded, err := gqlparser.LoadSchema(&ast.Source{Name: "goauth.graphql", Input: model.SDL})
	if err != nil {
		return nil, fmt.Errorf("graphql: the generated schema is invalid: %w", err)
	}
	return &graphQLService{
		schema:        loaded,
		model:         model,
		table:         table,
		limits:        limits,
		introspection: introspection,
		rules:         validationRules(introspection),
		logger:        logger,
	}, nil
}

func (s *graphQLService) SDL() string { return s.model.SDL }

// validationRules are the specification's rules. Without introspection the
// rules that suggest names ("Did you mean ...?") are replaced by their
// variants that do not, so that error messages do not reveal the schema
// introspection hides, and __schema and __type are refused.
func validationRules(introspection bool) *rules.Rules {
	set := rules.NewDefaultRules()
	if introspection {
		return set
	}
	for _, pair := range []struct{ with, without core.Rule }{
		{rules.FieldsOnCorrectTypeRule, rules.FieldsOnCorrectTypeRuleWithoutSuggestions},
		{rules.KnownArgumentNamesRule, rules.KnownArgumentNamesRuleWithoutSuggestions},
		{rules.KnownTypeNamesRule, rules.KnownTypeNamesRuleWithoutSuggestions},
		{rules.ValuesOfCorrectTypeRule, rules.ValuesOfCorrectTypeRuleWithoutSuggestions},
		{rules.ScalarLeafsRule, rules.ScalarLeafsRuleWithoutSuggestions},
	} {
		set.RemoveRule(pair.with.Name)
		set.AddRule(pair.without.Name, pair.without.RuleFunc)
	}
	set.AddRule("NoIntrospection", func(observers *core.Events, addError core.AddErrFunc) {
		observers.OnField(func(_ *core.Walker, field *ast.Field) {
			if field.Name == "__schema" || field.Name == "__type" {
				addError(core.Message("introspection is disabled"), core.At(field.Position))
			}
		})
	})
	return set
}

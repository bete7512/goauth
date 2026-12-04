//go:build integration

package testhelpers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/modules/graphql"
	"github.com/bete7512/goauth/pkg/modules/session"
	"github.com/stretchr/testify/require"
)

// GraphQLSetup configures SetupGraphQL.
type GraphQLSetup struct {
	GraphQL *graphql.Config
	// RateLimit nil disables rate limiting, as the other setups do; pass
	// &config.RateLimitModuleConfig{} for the defaults.
	RateLimit *config.RateLimitModuleConfig
	// Session uses the session strategy (cookies) instead of stateless.
	Session bool
	// Modules are registered before the graphql module.
	Modules []config.Component
}

// SetupGraphQL creates an auth instance with the graphql module.
func SetupGraphQL(t *testing.T, setup GraphQLSetup) (*auth.Auth, http.Handler, *graphql.Module) {
	t.Helper()
	rl := setup.RateLimit
	if rl == nil {
		rl = &config.RateLimitModuleConfig{Disabled: true}
	}
	cfg := &config.Config{
		Storage:   newStore(t),
		BasePath:  "/auth",
		Security:  defaultSecurityConfig("graphql-test-secret-key-32charsx", "graphql-test-encryption-key-32c!"),
		Core:      &config.CoreConfig{RequireEmailVerification: false},
		RateLimit: rl,
		Migration: config.MigrationConfig{Auto: true},
	}
	if setup.Session {
		cfg.Security.Session.AllowInsecureCookies = true
	}
	authInstance, err := auth.New(cfg)
	require.NoError(t, err)
	if setup.Session {
		require.NoError(t, authInstance.Use(session.New(&config.SessionModuleConfig{EnableSessionManagement: true})))
	}
	for _, module := range setup.Modules {
		require.NoError(t, authInstance.Use(module))
	}
	gql := graphql.New(setup.GraphQL)
	require.NoError(t, authInstance.Use(gql))
	return authInstance, initAuth(t, authInstance), gql
}

// GraphQL posts a GraphQL request to /auth/graphql.
func GraphQL(handler http.Handler, query string, variables map[string]any, headers ...map[string]string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"query": query, "variables": variables})
	req := httptest.NewRequest(http.MethodPost, "/auth/graphql", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	applyHeaders(req, headers)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

// GraphQLResult is a decoded GraphQL response.
type GraphQLResult struct {
	Data   map[string]any   `json:"data"`
	Errors []map[string]any `json:"errors"`
}

// ParseGraphQL decodes a GraphQL response.
func ParseGraphQL(t *testing.T, w *httptest.ResponseRecorder) GraphQLResult {
	t.Helper()
	var out GraphQLResult
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out), "body: %s", w.Body.String())
	return out
}

// ErrorCode returns the extensions.code of the result's i-th error.
func (r GraphQLResult) ErrorCode(i int) string {
	if i >= len(r.Errors) {
		return ""
	}
	extensions, _ := r.Errors[i]["extensions"].(map[string]any)
	code, _ := extensions["code"].(string)
	return code
}

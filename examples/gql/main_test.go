package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bete7512/goauth/pkg/config"
	"github.com/google/uuid"
)

// The requests README.md shows, run end to end against the example's setup.

type result struct {
	Data   map[string]any   `json:"data"`
	Errors []map[string]any `json:"errors"`
}

func (r result) code() string {
	if len(r.Errors) == 0 {
		return ""
	}
	extensions, _ := r.Errors[0]["extensions"].(map[string]any)
	code, _ := extensions["code"].(string)
	return code
}

func start(t *testing.T, console bool) *app {
	t.Helper()
	a, err := newApp(context.Background(), settings{
		Origin:  "http://localhost:8080",
		DSN:     "file:" + uuid.NewString() + "?mode=memory&cache=shared",
		Console: console,
		// The scenarios sign in more often than the default rules allow
		// from one address in a minute.
		RateLimit: &config.RateLimitModuleConfig{Disabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.auth.Close() })
	return a
}

func (a *app) query(t *testing.T, token, query string, variables map[string]any) result {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"query": query, "variables": variables})
	request := httptest.NewRequest(http.MethodPost, "/auth/graphql", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	a.handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status %d: %s", response.Code, response.Body.String())
	}
	var out result
	if err := json.Unmarshal(response.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, response.Body.String())
	}
	return out
}

const loginQuery = `mutation Login($email: String, $password: String!) {
  login(input: {email: $email, password: $password}) { access_token expires_in user { email } }
}`

func (a *app) login(t *testing.T, email string) string {
	t.Helper()
	res := a.query(t, "", loginQuery, map[string]any{"email": email, "password": demoPassword})
	if len(res.Errors) > 0 {
		t.Fatalf("login %s: %v", email, res.Errors)
	}
	return res.Data["login"].(map[string]any)["access_token"].(string)
}

func TestSignInAndProfile(t *testing.T) {
	a := start(t, false)
	token := a.login(t, demoEmail)
	res := a.query(t, token, `{ me { email name } }`, nil)
	if len(res.Errors) > 0 || res.Data["me"].(map[string]any)["email"] != demoEmail {
		t.Fatalf("me: %+v", res)
	}

	res = a.query(t, "", loginQuery, map[string]any{"email": demoEmail, "password": "wrong"})
	if res.code() != "INVALID_CREDENTIALS" {
		t.Fatalf("wrong password: %+v", res)
	}
	res = a.query(t, "", `{ me { email } }`, nil)
	if res.code() != "UNAUTHORIZED" {
		t.Fatalf("no token: %+v", res)
	}
}

func TestOrganizations(t *testing.T) {
	a := start(t, false)
	token := a.login(t, demoEmail)
	res := a.query(t, token, `mutation { orgCreate(input: {name: "Acme", slug: "acme"}) { id name slug } }`, nil)
	if len(res.Errors) > 0 {
		t.Fatalf("orgCreate: %v", res.Errors)
	}
	orgID := res.Data["orgCreate"].(map[string]any)["id"].(string)

	// Two routes in one request.
	res = a.query(t, token, `query Org($org: String!) {
  orgMy { id name }
  orgMembersList(orgId: $org) { total list { role user { email } } }
}`, map[string]any{"org": orgID})
	if len(res.Errors) > 0 {
		t.Fatalf("org query: %v", res.Errors)
	}
	members := res.Data["orgMembersList"].(map[string]any)
	if members["total"] != float64(1) || members["list"].([]any)[0].(map[string]any)["role"] != "owner" {
		t.Fatalf("members: %+v", members)
	}

	other := a.login(t, adminEmail)
	res = a.query(t, other, `query($org: String!) { orgMembersList(orgId: $org) { total } }`, map[string]any{"org": orgID})
	if len(res.Errors) == 0 {
		t.Fatalf("a non-member read the members: %+v", res)
	}
}

func TestAdministration(t *testing.T) {
	a := start(t, false)
	const list = `{ adminUsersList(sort_field: "email", sort_dir: "asc") { total list { email is_super_admin } } }`
	res := a.query(t, a.login(t, demoEmail), list, nil)
	if len(res.Errors) == 0 || res.Data["adminUsersList"] != nil {
		t.Fatalf("a regular user listed users: %+v", res)
	}
	res = a.query(t, a.login(t, adminEmail), list, nil)
	if len(res.Errors) > 0 {
		t.Fatalf("admin list: %v", res.Errors)
	}
	users := res.Data["adminUsersList"].(map[string]any)
	if users["total"] != float64(2) {
		t.Fatalf("users: %+v", users)
	}
}

func TestLimitsAndIntrospection(t *testing.T) {
	a := start(t, false)
	res := a.query(t, "", `mutation {
  a: login(input: {email: "demo@example.com", password: "x"}) { access_token }
  b: login(input: {email: "demo@example.com", password: "y"}) { access_token }
}`, nil)
	if res.code() != "GRAPHQL_LIMIT_EXCEEDED" {
		t.Fatalf("two sign-in attempts in one request: %+v", res)
	}
	if res = a.query(t, "", `{ __schema { types { name } } }`, nil); res.code() != "GRAPHQL_VALIDATION_FAILED" {
		t.Fatalf("introspection is off by default: %+v", res)
	}

	open := start(t, true)
	if res = open.query(t, "", `{ __schema { queryType { name } } }`, nil); len(res.Errors) > 0 {
		t.Fatalf("introspection on: %v", res.Errors)
	}
}

func TestConsole(t *testing.T) {
	a := start(t, true)
	get := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		a.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response
	}
	page := get("/auth/graphql/console")
	if page.Code != http.StatusOK {
		t.Fatalf("console: %d", page.Code)
	}
	csp := page.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"script-src 'self' https://cdn.jsdelivr.net", "frame-ancestors 'none'", "connect-src 'self'"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("CSP %q lacks %q", csp, directive)
		}
	}
	html := page.Body.String()
	for _, want := range []string{`data-endpoint="/auth/graphql"`, "https://cdn.jsdelivr.net/npm/graphiql@", `integrity="sha384-`} {
		if !strings.Contains(html, want) {
			t.Errorf("console page lacks %q", want)
		}
	}
	if strings.Contains(html, "<script>") {
		t.Error("the page must have no inline script")
	}
	if get("/auth/graphql/console/assets/console.js").Code != http.StatusOK || get("/auth/graphql/console/assets/main.go").Code != http.StatusNotFound {
		t.Error("only the console's own files are served")
	}

	off := start(t, false)
	response := httptest.NewRecorder()
	off.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/auth/graphql/console", nil))
	if response.Code == http.StatusOK {
		t.Error("the console is served only when turned on")
	}
}

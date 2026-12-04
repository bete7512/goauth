//go:build integration

package integration_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/modules/admin"
	"github.com/bete7512/goauth/pkg/modules/csrf"
	"github.com/bete7512/goauth/pkg/modules/graphql"
	"github.com/bete7512/goauth/pkg/types"
	h "github.com/bete7512/goauth/tests/integration/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const gqlSignup = `mutation($input: CoreSignupRequestInput!) { signup(input: $input) { user { email name } } }`
const gqlLogin = `mutation($input: LoginInput!) { login(input: $input) { access_token refresh_token expires_in user { email } } }`

func gqlSignupAndLogin(t *testing.T, handler http.Handler, email string) string {
	t.Helper()
	res := h.ParseGraphQL(t, h.GraphQL(handler, gqlSignup, map[string]any{"input": map[string]any{"email": email, "password": "secret-pass", "name": "Ada"}}))
	require.Empty(t, res.Errors)
	res = h.ParseGraphQL(t, h.GraphQL(handler, gqlLogin, map[string]any{"input": map[string]any{"email": email, "password": "secret-pass"}}))
	require.Empty(t, res.Errors)
	token, _ := res.Data["login"].(map[string]any)["access_token"].(string)
	require.NotEmpty(t, token)
	return token
}

// TestGraphQL_Lifecycle: sign up, sign in and read the profile through
// GraphQL; the profile needs the bearer token exactly as GET /me does.
func TestGraphQL_Lifecycle(t *testing.T) {
	a, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{})
	events := h.RecordEvents(a, types.EventAfterSignup)

	token := gqlSignupAndLogin(t, handler, "ada@example.com")
	require.Eventually(t, func() bool { return events.Count() > 0 }, 2*time.Second, 10*time.Millisecond, "signup through GraphQL must fire the signup hooks")

	w := h.GraphQL(handler, `{ me { email name } alias: me { id } }`, nil, h.AuthHeader(token))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Equal(t, `{"data":{"me":{"email":"ada@example.com","name":"Ada"},"alias":{"id":`, w.Body.String()[:len(`{"data":{"me":{"email":"ada@example.com","name":"Ada"},"alias":{"id":`)], "fields keep the order of the selection")

	res := h.ParseGraphQL(t, h.GraphQL(handler, `{ me { email } }`, nil))
	require.Len(t, res.Errors, 1)
	assert.Equal(t, string(types.ErrUnauthorized), res.ErrorCode(0))
	assert.EqualValues(t, 401, res.Errors[0]["extensions"].(map[string]any)["status"])
	assert.Equal(t, []any{"me"}, res.Errors[0]["path"])
	assert.Nil(t, res.Data["me"])

	res = h.ParseGraphQL(t, h.GraphQL(handler, gqlLogin, map[string]any{"input": map[string]any{"email": "ada@example.com", "password": "wrong-pass"}}))
	require.Len(t, res.Errors, 1)
	assert.Equal(t, string(types.ErrInvalidCredentials), res.ErrorCode(0))
}

// TestGraphQL_OnlyRegisteredModules: routes of modules that are not
// registered are not in the schema.
func TestGraphQL_OnlyRegisteredModules(t *testing.T) {
	_, handler, gql := h.SetupGraphQL(t, h.GraphQLSetup{})
	assert.NotContains(t, gql.SDL(), "adminUsersList")
	res := h.ParseGraphQL(t, h.GraphQL(handler, `{ adminUsersList { total } }`, nil))
	assert.Equal(t, string(types.ErrGraphQLValidationFailed), res.ErrorCode(0))
	assert.NotContains(t, fmt.Sprint(res.Errors), "Did you mean", "suggestions reveal the schema")

	_, _, withAdmin := h.SetupGraphQL(t, h.GraphQLSetup{Modules: []config.Component{admin.New(nil)}})
	assert.Contains(t, withAdmin.SDL(), "adminUsersList")
}

// TestGraphQL_AdminNeedsAdmin: an admin field runs the admin route's own
// authorization.
func TestGraphQL_AdminNeedsAdmin(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{Modules: []config.Component{admin.New(nil)}})
	token := gqlSignupAndLogin(t, handler, "user@example.com")
	res := h.ParseGraphQL(t, h.GraphQL(handler, `{ adminUsersList { total list { email } } }`, nil, h.AuthHeader(token)))
	require.Len(t, res.Errors, 1)
	assert.Contains(t, []string{string(types.ErrForbidden), string(types.ErrUnauthorized)}, res.ErrorCode(0))
	assert.Nil(t, res.Data["adminUsersList"])
}

// TestGraphQL_PathArgumentsCannotEscape: a path argument cannot name
// another path.
func TestGraphQL_PathArgumentsCannotEscape(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{Modules: []config.Component{admin.New(nil)}})
	for _, id := range []string{"..", ".", "", "a/b", `a\b`, "a\nb", strings.Repeat("x", 600)} {
		res := h.ParseGraphQL(t, h.GraphQL(handler, `query($id: String!) { adminUsersGet(id: $id) { email } }`, map[string]any{"id": id}))
		require.Len(t, res.Errors, 1, "id %q", id)
		assert.Equal(t, string(types.ErrGraphQLInvalidArgument), res.ErrorCode(0), "id %q", id)
	}
}

// TestGraphQL_Introspection: off by default, on when configured.
func TestGraphQL_Introspection(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{})
	for _, query := range []string{`{ __schema { types { name } } }`, `{ __type(name: "Query") { name } }`, `query { a: __typename ...F } fragment F on Query { __schema { queryType { name } } }`} {
		res := h.ParseGraphQL(t, h.GraphQL(handler, query, nil))
		require.Equal(t, string(types.ErrGraphQLValidationFailed), res.ErrorCode(0), query)
		require.Nil(t, res.Data, query)
	}

	_, open, _ := h.SetupGraphQL(t, h.GraphQLSetup{GraphQL: &graphql.Config{Introspection: true}})
	res := h.ParseGraphQL(t, h.GraphQL(open, `{ __schema { queryType { name fields { name type { kind ofType { name } } } } mutationType { name } } __type(name: "LoginInput") { kind inputFields { name type { kind } } } }`, nil))
	require.Empty(t, res.Errors)
	schema := res.Data["__schema"].(map[string]any)
	assert.Equal(t, "Query", schema["queryType"].(map[string]any)["name"])
	assert.Equal(t, "Mutation", schema["mutationType"].(map[string]any)["name"])
	assert.Equal(t, "INPUT_OBJECT", res.Data["__type"].(map[string]any)["kind"])
}

// TestGraphQL_RequestShape: POST with one JSON object only.
func TestGraphQL_RequestShape(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{})
	post := func(contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/graphql", bytes.NewBufferString(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	assert.Equal(t, http.StatusUnsupportedMediaType, post("text/plain", `{"query":"{ me { id } }"}`).Code, "a simple-request content type must be refused (CSRF)")
	assert.Equal(t, http.StatusUnsupportedMediaType, post("application/x-www-form-urlencoded", `query=%7B%7D`).Code)
	assert.Equal(t, http.StatusUnsupportedMediaType, post("", `{"query":"{ me { id } }"}`).Code)
	assert.Equal(t, http.StatusBadRequest, post("application/json", `[{"query":"{ me { id } }"},{"query":"{ me { id } }"}]`).Code, "batches are refused")
	assert.Equal(t, http.StatusBadRequest, post("application/json", `{"query":"{ me { id } }"} {"query":"x"}`).Code)
	assert.Equal(t, http.StatusBadRequest, post("application/json", `{"query":"{ me { id } }","bogus":1}`).Code)
	assert.Equal(t, http.StatusBadRequest, post("application/json", `{"query":"{ me { id } }","variables":[1]}`).Code)
	assert.Equal(t, http.StatusOK, post("application/json; charset=utf-8", `{"query":"{ __typename }"}`).Code)

	req := httptest.NewRequest(http.MethodGet, "/auth/graphql?query=%7B__typename%7D", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code, "GET is not served: a query in a URL is a CSRF and logging risk")
}

// TestGraphQL_Limits: the cost limits refuse a request before any route
// runs.
func TestGraphQL_Limits(t *testing.T) {
	a, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{})
	events := h.RecordEvents(a, types.EventAfterSignup)

	signup := func(alias, email string) string {
		return fmt.Sprintf(`%s: signup(input: {email: %q, password: "secret-pass"}) { user { email } }`, alias, email)
	}
	res := h.ParseGraphQL(t, h.GraphQL(handler, "mutation { "+signup("a", "a@example.com")+" "+signup("b", "b@example.com")+" }", nil))
	assert.Equal(t, string(types.ErrGraphQLLimitExceeded), res.ErrorCode(0), "a mutation calls one route by default")
	assert.Nil(t, res.Data)

	var many []string
	for i := 0; i < 11; i++ {
		many = append(many, fmt.Sprintf("m%d: me { id }", i))
	}
	res = h.ParseGraphQL(t, h.GraphQL(handler, "{ "+strings.Join(many, " ")+" }", nil))
	assert.Equal(t, string(types.ErrGraphQLLimitExceeded), res.ErrorCode(0), "a query calls at most 10 routes")

	// A fragment bomb: each level doubles the selection.
	var bomb strings.Builder
	bomb.WriteString("query { me { ...F0 } }\n")
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&bomb, "fragment F%d on CoreUserDTO { ...F%d ...F%d }\n", i, i+1, i+1)
	}
	bomb.WriteString("fragment F30 on CoreUserDTO { id email }\n")
	start := time.Now()
	res = h.ParseGraphQL(t, h.GraphQL(handler, bomb.String(), nil))
	assert.Equal(t, string(types.ErrGraphQLLimitExceeded), res.ErrorCode(0))
	assert.Less(t, time.Since(start), time.Second)

	deep := "{ me " + strings.Repeat("{ ... on CoreUserDTO ", 20) + "{ id }" + strings.Repeat(" }", 20) + " }"
	res = h.ParseGraphQL(t, h.GraphQL(handler, deep, nil))
	assert.NotEmpty(t, res.Errors)

	cycle := "query { me { ...A } } fragment A on CoreUserDTO { ...B } fragment B on CoreUserDTO { ...A }"
	res = h.ParseGraphQL(t, h.GraphQL(handler, cycle, nil))
	assert.NotEmpty(t, res.Errors)

	res = h.ParseGraphQL(t, h.GraphQL(handler, "{ "+strings.Repeat("a ", 2500)+"}", nil))
	assert.Equal(t, string(types.ErrGraphQLParseFailed), res.ErrorCode(0), "the token limit applies while parsing")

	res = h.ParseGraphQL(t, h.GraphQL(handler, "{ me { id } } # "+strings.Repeat("x", 20<<10), nil))
	assert.Equal(t, string(types.ErrGraphQLLimitExceeded), res.ErrorCode(0))

	assert.Zero(t, events.Count(), "no refused request may run a route")
}

// TestGraphQL_RateLimitsShared: a field counts against its route's own
// rate limit, together with the REST route.
func TestGraphQL_RateLimitsShared(t *testing.T) {
	rl := &config.RateLimitModuleConfig{Rules: []config.RateLimitRuleConfig{{
		Name: "credential_ip", ApplyTo: []types.RouteName{types.RouteLogin}, Key: types.RateLimitKeyIP, Limit: 3, Window: time.Hour,
	}}}
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{RateLimit: rl})
	for i := 0; i < 2; i++ {
		w := h.JSONPost(handler, "/auth/login", map[string]any{"email": "nobody@example.com", "password": "x-pass"})
		require.Equal(t, http.StatusUnauthorized, w.Code)
	}
	login := func() h.GraphQLResult {
		return h.ParseGraphQL(t, h.GraphQL(handler, gqlLogin, map[string]any{"input": map[string]any{"email": "nobody@example.com", "password": "x-pass"}}))
	}
	assert.Equal(t, string(types.ErrInvalidCredentials), login().ErrorCode(0))
	res := login()
	require.Len(t, res.Errors, 1)
	assert.EqualValues(t, 429, res.Errors[0]["extensions"].(map[string]any)["status"])
	w := h.JSONPost(handler, "/auth/login", map[string]any{"email": "nobody@example.com", "password": "x-pass"})
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
}

// TestGraphQL_SessionCookies: cookies a route sets are set on the GraphQL
// response, and the session they carry works on the next request.
func TestGraphQL_SessionCookies(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{Session: true})
	res := h.ParseGraphQL(t, h.GraphQL(handler, gqlSignup, map[string]any{"input": map[string]any{"email": "s@example.com", "password": "secret-pass"}}))
	require.Empty(t, res.Errors)
	w := h.GraphQL(handler, `mutation { login(input: {email: "s@example.com", password: "secret-pass"}) { user { email } } }`, nil)
	res = h.ParseGraphQL(t, w)
	require.Empty(t, res.Errors, w.Body.String())
	cookies := w.Result().Cookies()
	require.NotEmpty(t, cookies, "login must set the session cookies on the GraphQL response")

	req := httptest.NewRequest(http.MethodPost, "/auth/graphql", bytes.NewBufferString(`{"query":"{ me { email } }"}`))
	req.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	me := httptest.NewRecorder()
	handler.ServeHTTP(me, req)
	res = h.ParseGraphQL(t, me)
	require.Empty(t, res.Errors, me.Body.String())
	assert.Equal(t, "s@example.com", res.Data["me"].(map[string]any)["email"])
}

// TestGraphQL_Directives: @skip and @include decide which routes run.
func TestGraphQL_Directives(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{})
	token := gqlSignupAndLogin(t, handler, "d@example.com")
	res := h.ParseGraphQL(t, h.GraphQL(handler, `query($no: Boolean!) { a: me @skip(if: true) { id } b: me @include(if: $no) { id } c: me { email } }`, map[string]any{"no": false}, h.AuthHeader(token)))
	require.Empty(t, res.Errors)
	assert.NotContains(t, res.Data, "a")
	assert.NotContains(t, res.Data, "b")
	assert.Equal(t, "d@example.com", res.Data["c"].(map[string]any)["email"])
}

// TestGraphQL_CSRF: with the csrf module, the GraphQL endpoint needs the
// token like every other POST route, and the fields it calls see it too.
func TestGraphQL_CSRF(t *testing.T) {
	_, handler, _ := h.SetupGraphQL(t, h.GraphQLSetup{Session: true, Modules: []config.Component{csrf.New(nil)}})
	signup := `{"query":"mutation { signup(input: {email: \"c@example.com\", password: \"secret-pass\"}) { user { email } } }"}`
	post := func(headers map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/graphql", bytes.NewBufferString(signup))
		req.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	assert.Equal(t, http.StatusForbidden, post(nil, nil).Code, "the endpoint itself is CSRF-checked")

	issued := h.JSONGet(handler, "/auth/csrf-token")
	require.Equal(t, http.StatusOK, issued.Code)
	token := h.ParseJSON(t, issued.Body)["data"].(map[string]any)["csrf_token"].(string)
	w := post(map[string]string{"X-CSRF-Token": token}, issued.Result().Cookies())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	res := h.ParseGraphQL(t, w)
	require.Empty(t, res.Errors)
	assert.Equal(t, "c@example.com", res.Data["signup"].(map[string]any)["user"].(map[string]any)["email"])
}

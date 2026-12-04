package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bete7512/goauth/internal/docs/openapi"
	"github.com/bete7512/goauth/internal/modules/graphql/schema"
	"github.com/bete7512/goauth/internal/utils/logger"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/stretchr/testify/suite"
)

const testSpec = `
openapi: 3.0.0
info: {title: t, version: "1"}
paths:
  /items/{id}:
    get:
      operationId: getItem
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  data: {$ref: '#/components/schemas/Item'}
  /items:
    get:
      operationId: listItems
      parameters:
        - {name: limit, in: query, schema: {type: integer}}
        - {name: tag, in: query, schema: {type: array, items: {type: string}}}
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  data:
                    type: array
                    items: {$ref: '#/components/schemas/Item'}
    post:
      operationId: createItem
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [display_name]
              properties:
                display_name: {type: string}
                count: {type: integer}
      responses:
        '201':
          description: created
          content:
            application/json:
              schema:
                type: object
                properties:
                  data: {$ref: '#/components/schemas/Item'}
  /ping:
    post:
      operationId: ping
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  message: {type: string}
components:
  schemas:
    Item:
      type: object
      properties:
        id: {type: string}
        display_name: {type: string}
        count: {type: integer}
`

// fakeTable answers every route with the configured handler and records the
// requests it was given.
type fakeTable struct {
	handlers map[string]http.HandlerFunc
	requests []*http.Request
	bodies   []string
	err      error
}

func (f *fakeTable) Routes() []config.RouteInfo       { return nil }
func (f *fakeTable) OpenAPIDocument() ([]byte, error) { return nil, nil }
func (f *fakeTable) Serve(w http.ResponseWriter, r *http.Request, name string) error {
	if f.err != nil {
		return f.err
	}
	body := new(strings.Builder)
	if r.Body != nil {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		body.Write(buf[:n])
	}
	f.requests = append(f.requests, r)
	f.bodies = append(f.bodies, body.String())
	handler, ok := f.handlers[name]
	if !ok {
		return fmt.Errorf("no route named %q", name)
	}
	handler(w, r)
	return nil
}

type ServiceSuite struct {
	suite.Suite
	table   *fakeTable
	service *graphQLService
	limits  Limits
}

func TestServiceSuite(t *testing.T) { suite.Run(t, new(ServiceSuite)) }

func defaultLimits() Limits {
	return Limits{MaxQueryBytes: 16 << 10, MaxTokens: 2000, MaxDepth: 15, MaxFields: 500, MaxQueryFields: 10, MaxMutationFields: 1, MaxResponseBytes: 1 << 20}
}

func (s *ServiceSuite) SetupTest() {
	s.limits = defaultLimits()
	s.build(false)
}

func (s *ServiceSuite) build(introspection bool) {
	doc, err := openapi.ParseDocument([]byte(testSpec))
	s.Require().NoError(err)
	model, err := schema.Build(doc, []schema.Route{
		{Name: "items.get", Method: http.MethodGet, Path: "/api/items/{id}", SpecPath: "/items/{id}"},
		{Name: "items.list", Method: http.MethodGet, Path: "/api/items", SpecPath: "/items"},
		{Name: "items.create", Method: http.MethodPost, Path: "/api/items", SpecPath: "/items"},
		{Name: "ping", Method: http.MethodPost, Path: "/api/ping", SpecPath: "/ping"},
	}, schema.Options{})
	s.Require().NoError(err)
	s.table = &fakeTable{handlers: map[string]http.HandlerFunc{
		"items.get": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"data":{"id":%q,"display_name":"Item %s","count":3}}`, r.PathValue("id"), r.PathValue("id"))
		},
		"items.list": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"data":[{"id":"1","count":1},{"id":"2","count":2}]}`))
		},
		"items.create": func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"9"}}`))
		},
		"ping": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"message":"pong"}`))
		},
	}}
	service, err := NewGraphQLService(s.table, model, s.limits, introspection, logger.NewLogrusLogger())
	s.Require().NoError(err)
	s.service = service
}

func (s *ServiceSuite) outer() *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/graphql", nil)
	r.Header.Set("Authorization", "Bearer t")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Length", "99")
	r.Header.Set("X-HTTP-Method-Override", "DELETE")
	r.Header.Set("Connection", "X-Secret")
	r.Header.Set("X-Secret", "hop")
	r.RemoteAddr = "203.0.113.7:4000"
	return r
}

func (s *ServiceSuite) run(query string, variables map[string]any) (map[string]any, http.Header) {
	header := http.Header{}
	response, authErr := s.service.Execute(context.Background(), s.outer(), header, &Request{Query: query, Variables: variables})
	s.Require().Nil(authErr)
	encoded, err := json.Marshal(response)
	s.Require().NoError(err)
	var out map[string]any
	s.Require().NoError(json.Unmarshal(encoded, &out))
	return out, header
}

func code(out map[string]any) string {
	errs, _ := out["errors"].([]any)
	if len(errs) == 0 {
		return ""
	}
	extensions, _ := errs[0].(map[string]any)["extensions"].(map[string]any)
	value, _ := extensions["code"].(string)
	return value
}

func (s *ServiceSuite) TestQueryRunsRouteWithArguments() {
	out, _ := s.run(`{ itemsGet(id: "a b") { id display_name count } }`, nil)
	s.Nil(out["errors"])
	s.Equal(map[string]any{"id": "a b", "display_name": "Item a b", "count": float64(3)}, out["data"].(map[string]any)["itemsGet"])
	request := s.table.requests[0]
	s.Equal(http.MethodGet, request.Method)
	s.Equal("/api/items/a%20b", request.URL.EscapedPath())
	s.Equal("Bearer t", request.Header.Get("Authorization"), "credentials are carried")
	s.Empty(request.Header.Get("X-HTTP-Method-Override"))
	s.Empty(request.Header.Get("Content-Length"))
	s.Empty(request.Header.Get("Content-Type"), "a request without a body has no content type")
	s.Empty(request.Header.Get("X-Secret"), "headers named by Connection are hop-by-hop")
	s.Equal("203.0.113.7:4000", request.RemoteAddr, "rate limits see the client's address")
}

func (s *ServiceSuite) TestQueryParametersAndLists() {
	out, _ := s.run(`{ itemsList(limit: 5, tag: ["x", "y"]) { id } }`, nil)
	s.Nil(out["errors"])
	s.Equal("limit=5&tag=x&tag=y", s.table.requests[0].URL.RawQuery)
	s.Len(out["data"].(map[string]any)["itemsList"], 2)
}

func (s *ServiceSuite) TestMutationSendsBodyAndForwardsCookies() {
	out, header := s.run(`mutation($n: String!) { itemsCreate(input: {display_name: $n, count: 2}) { id } }`, map[string]any{"n": "New"})
	s.Nil(out["errors"])
	s.JSONEq(`{"display_name":"New","count":2}`, s.table.bodies[0])
	s.Equal("application/json", s.table.requests[0].Header.Get("Content-Type"))
	s.Contains(header.Get("Set-Cookie"), "session=abc")
}

func (s *ServiceSuite) TestEmptyAnswerIsBoolean() {
	out, _ := s.run(`mutation { ping }`, nil)
	s.Nil(out["errors"])
	s.Equal(true, out["data"].(map[string]any)["ping"])
}

func (s *ServiceSuite) TestRouteErrorKeepsItsCode() {
	s.table.handlers["items.get"] = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"data":{"code":"RATE_LIMIT_EXCEEDED","message":"slow down","details":{"rule":"x"}}}`))
	}
	out, _ := s.run(`{ itemsGet(id: "1") { id } }`, nil)
	s.Equal("RATE_LIMIT_EXCEEDED", code(out))
	extensions := out["errors"].([]any)[0].(map[string]any)["extensions"].(map[string]any)
	s.EqualValues(429, extensions["status"])
	s.EqualValues(30, extensions["retry_after"])
	s.Equal(map[string]any{"rule": "x"}, extensions["details"])
	s.Equal([]any{"itemsGet"}, out["errors"].([]any)[0].(map[string]any)["path"])
}

func (s *ServiceSuite) TestPlainTextErrorIsNotEchoed() {
	s.table.handlers["items.get"] = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "stack trace: secret", http.StatusInternalServerError)
	}
	out, _ := s.run(`{ itemsGet(id: "1") { id } }`, nil)
	s.Equal(string(types.ErrInternalError), code(out))
	s.NotContains(fmt.Sprint(out), "secret")
}

func (s *ServiceSuite) TestOversizedAnswer() {
	s.limits.MaxResponseBytes = 64
	s.build(false)
	s.table.handlers["items.get"] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"data":{"id":%q}}`, strings.Repeat("x", 100))
	}
	out, _ := s.run(`{ itemsGet(id: "1") { id } }`, nil)
	s.Equal(string(types.ErrGraphQLLimitExceeded), code(out))
}

func (s *ServiceSuite) TestWrongTypeFromRoute() {
	s.table.handlers["items.get"] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"id":"1","count":99999999999}}`))
	}
	out, _ := s.run(`{ itemsGet(id: "1") { id count } }`, nil)
	s.Equal(string(types.ErrGraphQLResultInvalid), code(out), "an Int beyond 32 bits is an error, not a wrapped number")
	s.Equal(map[string]any{"id": "1", "count": nil}, out["data"].(map[string]any)["itemsGet"])
}

func (s *ServiceSuite) TestPanicInRouteIsContained() {
	s.table.handlers["items.get"] = func(http.ResponseWriter, *http.Request) { panic("boom") }
	out, _ := s.run(`{ a: itemsGet(id: "1") { id } b: itemsList { id } }`, nil)
	s.Equal(string(types.ErrInternalError), code(out))
	s.Len(out["data"].(map[string]any)["b"], 2, "other fields still run")
}

func (s *ServiceSuite) TestAbortHandlerPanicPropagates() {
	s.table.handlers["items.get"] = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	s.PanicsWithValue(http.ErrAbortHandler, func() { s.run(`{ itemsGet(id: "1") { id } }`, nil) })
}

func (s *ServiceSuite) TestServeErrorIsHidden() {
	s.table.err = fmt.Errorf("internal detail")
	out, _ := s.run(`{ itemsGet(id: "1") { id } }`, nil)
	s.Equal(string(types.ErrGraphQLRouteFailed), code(out))
	s.NotContains(fmt.Sprint(out), "internal detail")
}

func (s *ServiceSuite) TestPathArguments() {
	for _, id := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b", "a\u0085b", strings.Repeat("x", maxPathValue+1)} {
		out, _ := s.run(`query($id: String!) { itemsGet(id: $id) { id } }`, map[string]any{"id": id})
		s.Equal(string(types.ErrGraphQLInvalidArgument), code(out), "id %q", id)
	}
	s.Empty(s.table.requests, "no refused argument reaches a route")
}

func (s *ServiceSuite) TestRootFieldLimits() {
	out, _ := s.run(`mutation { a: ping b: ping }`, nil)
	s.Equal(string(types.ErrGraphQLLimitExceeded), code(out))
	s.Nil(out["data"])
	s.Empty(s.table.requests)

	out, _ = s.run(`{ __typename a: __typename }`, nil)
	s.Nil(out["errors"], "__typename calls no route")

	out, _ = s.run(`{ a: itemsList { id } a: itemsList { count } }`, nil)
	s.Nil(out["errors"])
	s.Len(s.table.requests, 1, "fields merged under one response key call the route once")
	s.Equal(map[string]any{"id": "1", "count": float64(1)}, out["data"].(map[string]any)["a"].([]any)[0])
}

func (s *ServiceSuite) TestOperationSelection() {
	out, _ := s.run(`query A { __typename } query B { __typename }`, nil)
	s.Equal(string(types.ErrGraphQLBadRequest), code(out))
	header := http.Header{}
	response, _ := s.service.Execute(context.Background(), s.outer(), header, &Request{Query: `query A { __typename } mutation B { ping }`, OperationName: "B"})
	s.Empty(response.Errors)
	s.Len(s.table.requests, 1)
}

func (s *ServiceSuite) TestFragmentBombIsRefusedQuickly() {
	var bomb strings.Builder
	bomb.WriteString("query { itemsList { ...F0 } }\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&bomb, "fragment F%d on Item { ...F%d ...F%d }\n", i, i+1, i+1)
	}
	bomb.WriteString("fragment F60 on Item { id }\n")
	start := time.Now()
	out, _ := s.run(bomb.String(), nil)
	s.Equal(string(types.ErrGraphQLLimitExceeded), code(out))
	s.Less(time.Since(start), 200*time.Millisecond)
	s.Empty(s.table.requests)
}

func (s *ServiceSuite) TestUnusedFragmentBombIsRefused() {
	var bomb strings.Builder
	bomb.WriteString("query { __typename }\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&bomb, "fragment F%d on Item { ...F%d ...F%d }\n", i, i+1, i+1)
	}
	bomb.WriteString("fragment F60 on Item { id }\n")
	out, _ := s.run(bomb.String(), nil)
	s.Equal(string(types.ErrGraphQLLimitExceeded), code(out), "validation would expand unused fragments too")
}

func (s *ServiceSuite) TestFragmentCycle() {
	out, _ := s.run(`query { itemsList { ...A } } fragment A on Item { ...B } fragment B on Item { ...A id }`, nil)
	s.NotEmpty(out["errors"])
	s.Empty(s.table.requests)
}

func (s *ServiceSuite) TestDepthLimit() {
	s.limits.MaxDepth = 2
	s.build(false)
	out, _ := s.run(`{ itemsList { id } }`, nil)
	s.Nil(out["errors"])
	out, _ = s.run(`{ itemsList { ... on Item { ... on Item { id } } } }`, nil)
	s.Nil(out["errors"], "fragments do not add depth")
	s.limits.MaxDepth = 1
	s.build(false)
	out, _ = s.run(`{ itemsList { id } }`, nil)
	s.Equal(string(types.ErrGraphQLLimitExceeded), code(out))
}

func (s *ServiceSuite) TestSizeAndTokenLimits() {
	s.limits.MaxQueryBytes = 32
	s.build(false)
	out, _ := s.run(`{ itemsList { id display_name count } }`, nil)
	s.Equal(string(types.ErrGraphQLLimitExceeded), code(out))

	s.limits = defaultLimits()
	s.limits.MaxTokens = 5
	s.build(false)
	out, _ = s.run(`{ itemsList { id display_name count __typename } }`, nil)
	s.Equal(string(types.ErrGraphQLParseFailed), code(out))
}

func (s *ServiceSuite) TestNoSuggestionsWithoutIntrospection() {
	out, _ := s.run(`{ itemsLis { id } }`, nil)
	s.Equal(string(types.ErrGraphQLValidationFailed), code(out))
	s.NotContains(fmt.Sprint(out), "Did you mean")
	out, _ = s.run(`{ __schema { types { name } } }`, nil)
	s.Equal(string(types.ErrGraphQLValidationFailed), code(out))
	out, _ = s.run(`{ __type(name: "Item") { name } }`, nil)
	s.Equal(string(types.ErrGraphQLValidationFailed), code(out))
}

func (s *ServiceSuite) TestIntrospection() {
	s.build(true)
	out, _ := s.run(`{ __type(name: "Item") { kind name fields { name type { kind name } } } __schema { queryType { name } directives { name } } }`, nil)
	s.Nil(out["errors"])
	item := out["data"].(map[string]any)["__type"].(map[string]any)
	s.Equal("OBJECT", item["kind"])
	s.Len(item["fields"], 3)
	out, _ = s.run(`{ itemsLis { id } }`, nil)
	s.Contains(fmt.Sprint(out), "Did you mean")
}

func (s *ServiceSuite) TestVariablesAreChecked() {
	out, _ := s.run(`mutation($n: String!) { itemsCreate(input: {display_name: $n}) { id } }`, map[string]any{"n": float64(5)})
	s.Equal(string(types.ErrGraphQLValidationFailed), code(out), "a number is not a String")
	out, _ = s.run(`mutation { itemsCreate(input: {display_name: "x", is_super_admin: true}) { id } }`, nil)
	s.NotEmpty(out["errors"], "unknown input fields are refused, so nothing unlisted reaches a route")
	s.Empty(s.table.requests)
}

func (s *ServiceSuite) TestErrorsAreCapped() {
	var fields []string
	for i := 0; i < 200; i++ {
		fields = append(fields, fmt.Sprintf("f%d: nope", i))
	}
	out, _ := s.run("{ "+strings.Join(fields, " ")+" }", nil)
	s.LessOrEqual(len(out["errors"].([]any)), maxErrors)
}

func TestOrderedMapKeepsOrder(t *testing.T) {
	m := &orderedMap{}
	m.set("z", 1)
	m.set("a", "x")
	encoded, err := json.Marshal(m)
	if err != nil || string(encoded) != `{"z":1,"a":"x"}` {
		t.Fatalf("got %s, %v", encoded, err)
	}
}

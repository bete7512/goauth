package schema

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bete7512/goauth/internal/docs/openapi"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
)

const spec = `
openapi: 3.0.0
info: {title: t, version: "1"}
paths:
  /me:
    get:
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  data:
                    type: object
                    properties:
                      id: {type: string}
                      "first-name": {type: string}
                      role: {type: string, enum: [owner, member]}
                      meta: {type: object, additionalProperties: true}
  /graphql:
    post:
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
  /ui:
    get:
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
  /callback:
    get:
      responses:
        '302': {description: redirect}
  /file:
    get:
      responses:
        '200': {description: ok, content: {text/html: {schema: {type: string}}}}
  /items/{id}:
    delete:
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses:
        '204': {description: gone}
`

func build(t *testing.T, routes []Route, opts Options) *Model {
	t.Helper()
	doc, err := openapi.ParseDocument([]byte(spec))
	require.NoError(t, err)
	model, err := Build(doc, routes, opts)
	require.NoError(t, err)
	_, loadErr := gqlparser.LoadSchema(&ast.Source{Input: model.SDL})
	require.NoError(t, loadErr, model.SDL)
	return model
}

var routes = []Route{
	{Name: "core.me", Method: http.MethodGet, Path: "/auth/me", SpecPath: "/me"},
	{Name: "graphql.execute", Method: http.MethodPost, Path: "/auth/graphql", SpecPath: "/graphql"},
	{Name: "ui.page", Method: http.MethodGet, Path: "/auth/ui", SpecPath: "/ui"},
	{Name: "oauth.callback", Method: http.MethodGet, Path: "/auth/callback", SpecPath: "/callback"},
	{Name: "files.get", Method: http.MethodGet, Path: "/auth/file", SpecPath: "/file"},
	{Name: "items.delete", Method: http.MethodDelete, Path: "/auth/items/{id}", SpecPath: "/items/{id}"},
	{Name: "items.unknown", Method: http.MethodGet, Path: "/auth/nowhere", SpecPath: "/nowhere"},
}

func TestBuildOffersOnlyEligibleRoutes(t *testing.T) {
	model := build(t, routes, Options{})
	require.Contains(t, model.Fields, "me")
	require.Contains(t, model.Fields, "itemsDelete")
	require.Len(t, model.Fields, 2, "graphql.*, ui.*, redirects, non-JSON and undocumented routes are not offered, even without a Match function")

	me := model.Fields["me"]
	require.True(t, me.Envelope)
	require.False(t, me.Mutation)
	deleted := model.Fields["itemsDelete"]
	require.True(t, deleted.Empty)
	require.True(t, deleted.Mutation)
	require.Equal(t, []Arg{{Name: "id", Param: "id", In: InPath}}, deleted.Args)

	reasons := map[string]string{}
	for _, skipped := range model.Skipped {
		reasons[skipped.Route] = skipped.Reason
	}
	require.Contains(t, reasons["oauth.callback"], "redirects")
	require.Contains(t, reasons["files.get"], "not JSON")
	require.Contains(t, reasons["items.unknown"], "no operation")
	require.NotContains(t, reasons, "graphql.execute")
}

func TestBuildTypes(t *testing.T) {
	model := build(t, routes, Options{})
	require.Contains(t, model.SDL, "me: MeResult")
	require.Contains(t, model.SDL, "scalar JSON")
	var result map[string]string
	for name, fields := range model.Objects {
		if strings.HasPrefix(name, "MeResult") {
			result = fields
		}
	}
	require.NotNil(t, result)
	require.Equal(t, "first-name", result["first_name"], "a JSON name that is not a GraphQL name is mapped")
	require.Equal(t, "id", result["id"])
}

func TestBuildIncludeExcludeAndNames(t *testing.T) {
	model := build(t, routes, Options{Include: []string{"items.*"}})
	require.Len(t, model.Fields, 1)
	require.Contains(t, model.Fields, "itemsDelete")

	model = build(t, routes, Options{Include: []string{"items.*", "core.me"}, Exclude: []string{"items.*"}})
	require.Len(t, model.Fields, 1, "Exclude wins over Include")
	require.Contains(t, model.Fields, "me")

	model = build(t, routes, Options{Names: map[string]string{"core.me": "viewer"}})
	require.Contains(t, model.Fields, "viewer")
	require.NotContains(t, model.Fields, "me")
}

func TestBuildRefusesCollisionsAndBadNames(t *testing.T) {
	doc, err := openapi.ParseDocument([]byte(spec))
	require.NoError(t, err)
	_, err = Build(doc, routes, Options{Names: map[string]string{"core.me": "itemsDelete"}})
	require.ErrorContains(t, err, "both become the field")
	_, err = Build(doc, routes, Options{Names: map[string]string{"core.me": "__schema"}})
	require.ErrorContains(t, err, "not a GraphQL name")
	_, err = Build(doc, routes, Options{Names: map[string]string{"core.me": "bad name"}})
	require.ErrorContains(t, err, "not a GraphQL name")
}

func TestFieldName(t *testing.T) {
	for route, want := range map[string]string{
		"core.me":              "me",
		"core.change_password": "changePassword",
		"org.members.list":     "orgMembersList",
		"admin.users.get":      "adminUsersGet",
		"2fa.verify":           "_2faVerify",
	} {
		require.Equal(t, want, FieldName(route), route)
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	first := build(t, routes, Options{}).SDL
	reversed := append([]Route(nil), routes...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	require.Equal(t, first, build(t, reversed, Options{}).SDL)
}

//go:build integration

package testhelpers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/bete7512/goauth/internal/docs/openapi"
	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/stretchr/testify/require"
)

// The OpenAPI documents are written by hand, and more than documentation
// depends on them: the TypeScript client is generated from them and the
// graphql module builds its schema from them. Register therefore compares
// every successful exchange an integration test makes with the document of
// the modules that test registered, and fails the test where they disagree:
// a property the document does not declare, a value of another type, a
// status or body it does not describe.
//
// Only successful (2xx) JSON exchanges are compared. Errors share one
// envelope and are not described per operation.
//
// GOAUTH_SPEC_REPORT=<file> appends the disagreements to a file instead of
// failing, to see all of them in one run. GOAUTH_SPEC_SEEN=<file> appends
// the name of every route whose answer was compared, to see which operations
// no test reaches.

// specCheckBodyLimit is how much of a response is kept for comparison.
const specCheckBodyLimit = 1 << 20

// specCheckArrayItems is how many items of an array are compared.
const specCheckArrayItems = 25

// Register mounts the instance's routes on mux, like stdhttp.Register, and
// compares what they answer with the instance's OpenAPI document.
func Register(t *testing.T, mux *http.ServeMux, a *auth.Auth) http.Handler {
	t.Helper()
	check := newSpecCheck(t, a)
	for _, route := range a.Routes() {
		mux.Handle(route.Method+" "+route.Path, check.wrap(route))
	}
	return mux
}

type specCheck struct {
	t        *testing.T
	doc      *openapi.Document
	basePath string

	mu    sync.Mutex
	found map[string]struct{}
}

func newSpecCheck(t *testing.T, a *auth.Auth) *specCheck {
	t.Helper()
	spec, err := a.GenerateOpenAPIDocs(types.OpenAPIConfig{Title: "spec check", Version: "0"})
	require.NoError(t, err)
	doc, err := openapi.ParseDocument(spec)
	require.NoError(t, err)
	check := &specCheck{t: t, doc: doc, basePath: strings.TrimRight(a.Config().BasePath, "/"), found: map[string]struct{}{}}
	t.Cleanup(check.finish)
	return check
}

// finish reports what the test's requests turned up.
func (c *specCheck) finish() {
	c.mu.Lock()
	lines := make([]string, 0, len(c.found))
	for line := range c.found {
		lines = append(lines, line)
	}
	c.mu.Unlock()
	if len(lines) == 0 {
		return
	}
	sort.Strings(lines)
	if path := os.Getenv("GOAUTH_SPEC_REPORT"); path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			c.t.Errorf("spec check: %v", err)
			return
		}
		_, _ = file.WriteString(strings.Join(lines, "\n") + "\n")
		if err := file.Close(); err != nil {
			c.t.Errorf("spec check: %v", err)
		}
		return
	}
	c.t.Errorf("the OpenAPI document disagrees with what the routes answered (fix the module's docs/openapi.yml):\n  %s", strings.Join(lines, "\n  "))
}

func (c *specCheck) report(route config.RouteInfo, kind, pointer, detail string) {
	module := route.Name
	if dot := strings.IndexByte(module, '.'); dot > 0 {
		module = module[:dot]
	}
	line := strings.Join([]string{module, route.Name, kind, pointer, detail}, "\t")
	c.mu.Lock()
	c.found[line] = struct{}{}
	c.mu.Unlock()
}

type specRecorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (r *specRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *specRecorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if room := specCheckBodyLimit - r.body.Len(); room > 0 {
		if len(data) < room {
			room = len(data)
		}
		r.body.Write(data[:room])
	}
	return r.ResponseWriter.Write(data)
}

// Unwrap lets http.ResponseController reach the real writer.
func (r *specRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func isJSON(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "application/json"
}

func (c *specCheck) wrap(route config.RouteInfo) http.Handler {
	path := route.Path
	if !route.Absolute {
		path = strings.TrimPrefix(path, c.basePath)
	}
	op := c.doc.Operation(route.Method, path)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sent []byte
		if r.Body != nil && isJSON(r.Header.Get("Content-Type")) {
			sent, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(sent))
		}
		recorder := &specRecorder{ResponseWriter: w}
		route.Handler(recorder, r)

		if recorder.status < 200 || recorder.status > 299 {
			return
		}
		answeredJSON := isJSON(w.Header().Get("Content-Type")) && recorder.body.Len() > 0
		if op == nil && strings.HasPrefix(route.Name, "ui.") {
			// The console's routes serve its own pages and scripts; they
			// are not part of the API and are not documented.
			return
		}
		if op == nil {
			if answeredJSON {
				c.report(route, "route-undocumented", "", route.Method+" "+path+" answers JSON and has no operation")
			}
			return
		}
		c.checkNames(route, op, path)
		c.checkRequest(route, op, r, sent)
		c.checkResponse(route, op, recorder, answeredJSON)
	})
}

// checkNames compares the route's path parameter names with the document's.
func (c *specCheck) checkNames(route config.RouteInfo, op *openapi.Operation, path string) {
	routeNames, docNames := openapi.PathParameters(path), openapi.PathParameters(op.Path)
	for i := range routeNames {
		if i < len(docNames) && routeNames[i] != docNames[i] {
			c.report(route, "path-parameter-name", "", fmt.Sprintf("route says {%s}, document says {%s}", routeNames[i], docNames[i]))
		}
	}
	declared := map[string]bool{}
	for _, parameter := range op.Parameters() {
		if parameter.In == "path" {
			declared[parameter.Name] = true
		}
	}
	for _, name := range docNames {
		if !declared[name] {
			c.report(route, "path-parameter-undeclared", "", "{"+name+"} has no parameter entry")
		}
	}
}

func (c *specCheck) checkRequest(route config.RouteInfo, op *openapi.Operation, r *http.Request, sent []byte) {
	declared := map[string]bool{}
	for _, parameter := range op.Parameters() {
		if parameter.In == "query" {
			declared[parameter.Name] = true
		}
	}
	for name := range r.URL.Query() {
		if !declared[name] {
			c.report(route, "query-undeclared", name, "sent and accepted, not a declared query parameter")
		}
	}
	if len(bytes.TrimSpace(sent)) == 0 {
		return
	}
	var value any
	if err := json.Unmarshal(sent, &value); err != nil {
		return
	}
	if object, ok := value.(map[string]any); value == nil || ok && len(object) == 0 {
		return
	}
	body := op.RequestBody()
	if body.JSON == nil {
		c.report(route, "request-body-undocumented", "", "a JSON body was sent and accepted; the operation declares none")
		return
	}
	c.validate(route, "request", body.JSON, value, "")
}

func (c *specCheck) checkResponse(route config.RouteInfo, op *openapi.Operation, recorder *specRecorder, answeredJSON bool) {
	body, ok := op.Response(recorder.status)
	if !ok {
		c.report(route, "status-undocumented", "", fmt.Sprintf("answered %d", recorder.status))
		return
	}
	if !answeredJSON {
		return
	}
	if body.JSON == nil {
		c.report(route, "response-body-undocumented", "", fmt.Sprintf("%d answers JSON; the document declares no application/json schema", recorder.status))
		return
	}
	if recorder.body.Len() >= specCheckBodyLimit {
		return
	}
	var value any
	if err := json.Unmarshal(recorder.body.Bytes(), &value); err != nil {
		c.report(route, "response-not-json", "", err.Error())
		return
	}
	c.validate(route, "response", body.JSON, value, "")
	if path := os.Getenv("GOAUTH_SPEC_SEEN"); path != "" {
		if file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = file.WriteString(route.Name + "\n")
			_ = file.Close()
		}
	}
}

func kindOf(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if typed == math.Trunc(typed) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", value)
}

// validate compares a JSON value with a schema and reports each place they
// disagree. It checks what a typed client relies on: declared properties,
// value types, required properties and nulls.
func (c *specCheck) validate(route config.RouteInfo, side string, node map[string]any, value any, pointer string) {
	for _, problem := range c.problems(side, node, value, pointer, 0) {
		c.report(route, side+"-"+problem.kind, problem.pointer, problem.detail)
	}
}

type specProblem struct{ kind, pointer, detail string }

func (c *specCheck) problems(side string, node map[string]any, value any, pointer string, depth int) []specProblem {
	if depth > 40 {
		return nil
	}
	schema, _ := c.doc.Schema(node)
	if schema == nil {
		return []specProblem{{"schema-unresolved", pointer, "the schema or a reference in it cannot be followed"}}
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		options, ok := schema[key].([]any)
		if !ok {
			continue
		}
		var first []specProblem
		for i, raw := range options {
			option, _ := raw.(map[string]any)
			found := c.problems(side, option, value, pointer, depth+1)
			if len(found) == 0 {
				return nil
			}
			if i == 0 {
				first = found
			}
		}
		return first
	}
	if value == nil {
		if nullable, _ := schema["nullable"].(bool); nullable || side == "request" {
			return nil
		}
		return []specProblem{{"null", pointer, "null where the schema is not nullable"}}
	}
	declared, _ := schema["type"].(string)
	properties, hasProperties := schema["properties"].(map[string]any)
	if declared == "" && hasProperties {
		declared = "object"
	}
	got := kindOf(value)
	if declared == "" {
		return nil
	}
	if declared != got && (declared != "number" || got != "integer") {
		return []specProblem{{"type", pointer, fmt.Sprintf("schema says %s, value is %s", declared, got)}}
	}
	var out []specProblem
	if values, ok := schema["enum"].([]any); ok {
		matched := false
		for _, allowed := range values {
			if fmt.Sprint(allowed) == fmt.Sprint(value) {
				matched = true
			}
		}
		if !matched {
			out = append(out, specProblem{"enum", pointer, fmt.Sprintf("%v is not one of the declared values", value)})
		}
	}
	switch typed := value.(type) {
	case []any:
		items, _ := schema["items"].(map[string]any)
		if items == nil {
			return out
		}
		for i, item := range typed {
			if i >= specCheckArrayItems {
				break
			}
			out = append(out, c.problems(side, items, item, pointer+"/[]", depth+1)...)
		}
	case map[string]any:
		additional := schema["additionalProperties"]
		additionalSchema, _ := additional.(map[string]any)
		allowed, _ := additional.(bool)
		freeForm := !hasProperties && additional == nil
		names := make([]string, 0, len(typed))
		for name := range typed {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			at := pointer + "/" + name
			if property, ok := properties[name].(map[string]any); ok {
				out = append(out, c.problems(side, property, typed[name], at, depth+1)...)
				continue
			}
			switch {
			case additionalSchema != nil:
				out = append(out, c.problems(side, additionalSchema, typed[name], pointer+"/*", depth+1)...)
			case allowed || freeForm:
			default:
				out = append(out, specProblem{"property-undeclared", at, fmt.Sprintf("a %s the schema does not declare", kindOf(typed[name]))})
			}
		}
		if side == "response" {
			required, _ := schema["required"].([]any)
			for _, raw := range required {
				name, _ := raw.(string)
				if _, present := typed[name]; !present {
					out = append(out, specProblem{"required-missing", pointer + "/" + name, "required by the schema, absent from the answer"})
				}
			}
		}
	}
	return out
}

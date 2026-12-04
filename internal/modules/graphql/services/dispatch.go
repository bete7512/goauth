package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/bete7512/goauth/internal/modules/graphql/schema"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/vektah/gqlparser/v2/ast"
)

// maxPathValue caps the length of one path parameter.
const maxPathValue = 512

// droppedHeaders are not copied from the GraphQL request onto a route's
// request: they describe the outer request's connection or body, or would
// let a client change the method the route sees.
var droppedHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	"Content-Length", "Content-Type", "Content-Encoding", "Content-Md5", "Expect",
	"X-Http-Method-Override", "X-Http-Method", "X-Method-Override",
}

// dispatch calls the route behind a root field and returns the field's
// value as JSON decoded with UseNumber, or the error to report for it.
func (e *execution) dispatch(routed *schema.Field, field *ast.Field) (value any, failure *Error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if recovered == http.ErrAbortHandler {
				panic(recovered)
			}
			e.service.logger.Error("graphql: route panicked", "route", routed.Route, "error", fmt.Sprint(recovered))
			value, failure = nil, newError(types.ErrInternalError, "internal error")
		}
	}()

	definition := e.service.schema.Mutation
	if !routed.Mutation {
		definition = e.service.schema.Query
	}
	fieldDefinition := definition.Fields.ForName(routed.Name)
	args, failure := e.arguments(fieldDefinition.Arguments, field)
	if failure != nil {
		return nil, failure
	}
	inner, failure := e.request(routed, fieldDefinition, args)
	if failure != nil {
		return nil, failure
	}

	recorder := newRecorder(e.service.limits.MaxResponseBytes)
	if err := e.service.table.Serve(recorder, inner, routed.Route); err != nil {
		e.service.logger.Error("graphql: route could not be served", "route", routed.Route, "error", err.Error())
		return nil, newError(types.ErrGraphQLRouteFailed, "internal error")
	}
	for _, cookie := range recorder.header.Values("Set-Cookie") {
		e.header.Add("Set-Cookie", cookie)
	}
	return e.interpret(routed, recorder)
}

// request builds the route's request from the field's arguments.
func (e *execution) request(routed *schema.Field, definition *ast.FieldDefinition, args map[string]any) (*http.Request, *Error) {
	path := routed.Path
	pathValues := map[string]string{}
	query := url.Values{}
	var body []byte
	for _, arg := range routed.Args {
		value, given := args[arg.Name]
		switch arg.In {
		case schema.InPath:
			text, ok := scalarText(value)
			if !given || !ok {
				return nil, newError(types.ErrGraphQLInvalidArgument, fmt.Sprintf("argument %s is required", arg.Name))
			}
			if problem := checkPathValue(text); problem != "" {
				return nil, newError(types.ErrGraphQLInvalidArgument, fmt.Sprintf("argument %s %s", arg.Name, problem))
			}
			pathValues[arg.Param] = text
			path = strings.Replace(path, "{"+arg.Param+"}", url.PathEscape(text), 1)
		case schema.InQuery:
			if !given || value == nil {
				continue
			}
			items, isList := value.([]any)
			if !isList {
				items = []any{value}
			}
			for _, item := range items {
				text, ok := scalarText(item)
				if !ok {
					return nil, newError(types.ErrGraphQLInvalidArgument, fmt.Sprintf("argument %s must be a scalar or a list of scalars", arg.Name))
				}
				query.Add(arg.Param, text)
			}
		case schema.InBody:
			if !given || value == nil {
				continue
			}
			argument := definition.Arguments.ForName(arg.Name)
			encoded, err := json.Marshal(e.toJSON(argument.Type, value))
			if err != nil {
				return nil, newError(types.ErrGraphQLInvalidArgument, fmt.Sprintf("argument %s cannot be encoded", arg.Name))
			}
			body = encoded
		}
	}

	target := &url.URL{Path: unescapedPath(routed.Path, pathValues), RawPath: path, RawQuery: query.Encode()}
	inner, err := http.NewRequestWithContext(e.outer.Context(), routed.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, newError(types.ErrGraphQLInvalidArgument, "the arguments do not make a valid request")
	}
	inner.URL = target
	inner.RequestURI = target.RequestURI()
	inner.Header = e.outer.Header.Clone()
	for _, name := range droppedHeaders {
		inner.Header.Del(name)
	}
	for _, name := range connectionTokens(e.outer.Header) {
		inner.Header.Del(name)
	}
	if body != nil {
		inner.Header.Set("Content-Type", "application/json")
		inner.ContentLength = int64(len(body))
	} else {
		inner.Body = http.NoBody
		inner.ContentLength = 0
	}
	inner.Host = e.outer.Host
	inner.RemoteAddr = e.outer.RemoteAddr
	inner.TLS = e.outer.TLS
	inner.Proto, inner.ProtoMajor, inner.ProtoMinor = e.outer.Proto, e.outer.ProtoMajor, e.outer.ProtoMinor
	for name, value := range pathValues {
		inner.SetPathValue(name, value)
	}
	return inner, nil
}

// connectionTokens are the headers the Connection header names, which are
// also hop-by-hop.
func connectionTokens(header http.Header) []string {
	var out []string
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				out = append(out, token)
			}
		}
	}
	return out
}

func unescapedPath(pattern string, values map[string]string) string {
	for name, value := range values {
		pattern = strings.Replace(pattern, "{"+name+"}", value, 1)
	}
	return pattern
}

// checkPathValue refuses a path parameter that could name another route or
// another resource than the one meant: empty, a dot segment, a separator,
// or control characters.
func checkPathValue(value string) string {
	switch {
	case value == "":
		return "must not be empty"
	case value == "." || value == "..":
		return "must not be a dot segment"
	case len(value) > maxPathValue:
		return fmt.Sprintf("must be at most %d bytes", maxPathValue)
	case strings.ContainsAny(value, "/\\"):
		return "must not contain / or \\"
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "must not contain control characters"
		}
	}
	return ""
}

// scalarText is a scalar argument as text for a path or query parameter.
func scalarText(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case bool:
		return strconv.FormatBool(typed), true
	case json.Number:
		return typed.String(), true
	case int:
		return strconv.Itoa(typed), true
	case int64:
		return strconv.FormatInt(typed, 10), true
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), true
	}
	return "", false
}

// toJSON renames an input value's fields from their GraphQL names to the
// JSON property names the route reads.
func (e *execution) toJSON(typ *ast.Type, value any) any {
	if value == nil {
		return nil
	}
	if typ.Elem != nil {
		items, ok := value.([]any)
		if !ok {
			return value
		}
		out := make([]any, len(items))
		for i, item := range items {
			out[i] = e.toJSON(typ.Elem, item)
		}
		return out
	}
	definition := e.service.schema.Types[typ.NamedType]
	object, ok := value.(map[string]any)
	if definition == nil || definition.Kind != ast.InputObject || !ok {
		return value
	}
	names := e.service.model.Inputs[definition.Name]
	out := make(map[string]any, len(object))
	for name, fieldValue := range object {
		fieldDefinition := definition.Fields.ForName(name)
		if fieldDefinition == nil {
			continue
		}
		property := name
		if mapped, ok := names[name]; ok {
			property = mapped
		}
		out[property] = e.toJSON(fieldDefinition.Type, fieldValue)
	}
	return out
}

// interpret turns the route's answer into the field's value or error.
func (e *execution) interpret(routed *schema.Field, recorder *recorder) (any, *Error) {
	status := recorder.status
	if status == 0 {
		status = http.StatusOK
	}
	if recorder.overflow {
		return nil, newError(types.ErrGraphQLLimitExceeded, fmt.Sprintf("the route's answer is larger than %d bytes", e.service.limits.MaxResponseBytes))
	}
	if status >= 400 {
		return nil, routeError(status, recorder)
	}
	if status == http.StatusNoContent || routed.Empty {
		return true, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(recorder.body.Bytes()))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		e.service.logger.Error("graphql: route answered something other than JSON", "route", routed.Route, "status", status)
		return nil, newError(types.ErrGraphQLResultInvalid, "the route's answer is not JSON")
	}
	if routed.Envelope {
		envelope, ok := decoded.(map[string]any)
		if !ok {
			return nil, newError(types.ErrGraphQLResultInvalid, "the route's answer is not an envelope")
		}
		return envelope["data"], nil
	}
	return decoded, nil
}

// routeError is the GraphQL error for a route's error answer: its own code,
// message and details when it answered GoAuth's error envelope, otherwise a
// code for its status. A non-JSON error body is not echoed.
func routeError(status int, recorder *recorder) *Error {
	out := newError(statusCode(status), http.StatusText(status))
	out.Extensions["status"] = status
	if retry := recorder.header.Get("Retry-After"); retry != "" {
		if seconds, err := strconv.Atoi(retry); err == nil {
			out.Extensions["retry_after"] = seconds
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(recorder.body.Bytes()))
	decoder.UseNumber()
	var envelope map[string]any
	if decoder.Decode(&envelope) != nil {
		return out
	}
	for _, key := range []string{"error", "data"} {
		described, ok := envelope[key].(map[string]any)
		if !ok {
			continue
		}
		code, hasCode := described["code"].(string)
		message, hasMessage := described["message"].(string)
		if !hasCode || !hasMessage {
			continue
		}
		out.Message = message
		out.Extensions["code"] = code
		if details, ok := described["details"]; ok && details != nil {
			out.Extensions["details"] = details
		}
		break
	}
	return out
}

func statusCode(status int) types.ErrorCode {
	switch status {
	case http.StatusBadRequest:
		return types.ErrInvalidRequestBody
	case http.StatusUnauthorized:
		return types.ErrUnauthorized
	case http.StatusForbidden:
		return types.ErrForbidden
	case http.StatusNotFound:
		return types.ErrNotFound
	case http.StatusTooManyRequests:
		return types.ErrRateLimitExceeded
	case http.StatusRequestEntityTooLarge:
		return types.ErrGraphQLLimitExceeded
	}
	if status >= 500 {
		return types.ErrInternalError
	}
	return types.ErrGraphQLRouteFailed
}

// recorder captures a route's answer, keeping at most limit bytes of body.
type recorder struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	limit    int
	overflow bool
}

func newRecorder(limit int) *recorder {
	return &recorder{header: http.Header{}, limit: limit}
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 && status >= 200 {
		r.status = status
	}
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if r.overflow {
		return 0, io.ErrShortWrite
	}
	if r.body.Len()+len(p) > r.limit {
		r.overflow = true
		r.body.Reset()
		return 0, io.ErrShortWrite
	}
	return r.body.Write(p)
}

// Package handlers serves the graphql module's endpoint.
package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/bete7512/goauth/internal/modules/graphql/services"
	"github.com/bete7512/goauth/pkg/types"
)

// Media types of GraphQL over HTTP.
const (
	mediaJSON            = "application/json"
	mediaGraphQLResponse = "application/graphql-response+json"
)

// Handler serves POST requests carrying a GraphQL request as JSON.
type Handler struct {
	// Service returns the service, or nil while it is not ready.
	Service func() services.GraphQLService
	Logger  types.Logger
}

// wire is the request body. Unknown members are refused, so that a typo in
// "operationName" or "variables" is not silently ignored.
type wire struct {
	Query         *string         `json:"query"`
	OperationName *string         `json:"operationName"`
	Variables     json.RawMessage `json:"variables"`
	Extensions    json.RawMessage `json:"extensions"`
}

// Execute serves one GraphQL request.
func (h *Handler) Execute(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Add("Vary", "Accept")
	responseType := negotiate(r.Header.Get("Accept"))

	service := h.Service()
	if service == nil {
		h.write(w, responseType, http.StatusServiceUnavailable, requestFailure(types.ErrInternalError, "the GraphQL schema is not ready"))
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != mediaJSON || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		h.write(w, responseType, http.StatusUnsupportedMediaType, requestFailure(types.ErrGraphQLBadRequest, "the request must be application/json"))
		return
	}
	req, failure := decode(r.Body)
	if failure != nil {
		status := http.StatusBadRequest
		if failure.status != 0 {
			status = failure.status
		}
		h.write(w, responseType, status, requestFailure(failure.code, failure.message))
		return
	}

	response, authErr := service.Execute(r.Context(), r, header, req)
	if authErr != nil {
		h.write(w, responseType, http.StatusInternalServerError, requestFailure(types.ErrInternalError, "internal error"))
		return
	}
	status := http.StatusOK
	if !response.Executed && responseType == mediaGraphQLResponse {
		status = http.StatusBadRequest
	}
	h.write(w, responseType, status, response)
}

type decodeFailure struct {
	code    types.ErrorCode
	message string
	status  int
}

// decode reads the request: one JSON object, nothing after it. A JSON array
// (a batch) is refused: every operation in a batch would be one more round
// of route calls behind a single rate-limited request.
func decode(body io.Reader) (*services.Request, *decodeFailure) {
	raw, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, &decodeFailure{types.ErrGraphQLLimitExceeded, "the request body is too large", http.StatusRequestEntityTooLarge}
		}
		return nil, &decodeFailure{types.ErrGraphQLBadRequest, "the request body could not be read", 0}
	}
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &decodeFailure{types.ErrGraphQLBadRequest, "the request must be one JSON object; batches are not supported", 0}
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var parsed wire
	if err := decoder.Decode(&parsed); err != nil {
		return nil, &decodeFailure{types.ErrGraphQLBadRequest, "the request is not a valid GraphQL request", 0}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, &decodeFailure{types.ErrGraphQLBadRequest, "the request has data after its JSON object", 0}
	}
	if parsed.Query == nil || *parsed.Query == "" {
		return nil, &decodeFailure{types.ErrGraphQLBadRequest, "the request has no query", 0}
	}
	out := &services.Request{Query: *parsed.Query}
	if parsed.OperationName != nil {
		out.OperationName = *parsed.OperationName
	}
	if len(parsed.Variables) > 0 && string(parsed.Variables) != "null" {
		// Numbers decode as float64, not json.Number: the validator checks a
		// variable by its Go kind, and json.Number's kind is string, so it
		// would pass a number where the schema has a String.
		if err := json.Unmarshal(parsed.Variables, &out.Variables); err != nil || out.Variables == nil {
			return nil, &decodeFailure{types.ErrGraphQLBadRequest, "variables must be a JSON object", 0}
		}
	}
	return out, nil
}

func requestFailure(code types.ErrorCode, message string) *services.Response {
	return &services.Response{Errors: []*services.Error{{Message: message, Extensions: map[string]any{"code": string(code)}}}}
}

// negotiate picks the response media type: the GraphQL one when the client
// accepts it, JSON otherwise.
func negotiate(accept string) string {
	for _, part := range strings.Split(accept, ",") {
		mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err == nil && mediaType == mediaGraphQLResponse {
			return mediaGraphQLResponse
		}
	}
	return mediaJSON
}

func (h *Handler) write(w http.ResponseWriter, mediaType string, status int, response *services.Response) {
	encoded, err := json.Marshal(response)
	if err != nil {
		h.Logger.Error("graphql: response could not be encoded", "error", err.Error())
		encoded = []byte(`{"errors":[{"message":"internal error","extensions":{"code":"INTERNAL_ERROR"}}]}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", mediaType+"; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

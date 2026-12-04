package services

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/bete7512/goauth/pkg/types"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

// Response is a GraphQL response.
type Response struct {
	// Data is the result. It is present only once execution started, and
	// may then be null.
	Data any
	// Executed reports that execution started, so that "data" is written
	// even when it is null.
	Executed bool
	Errors   []*Error
}

// MarshalJSON writes "errors" first, as the specification suggests, and
// "data" only when execution started.
func (r *Response) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	if len(r.Errors) > 0 {
		encoded, err := json.Marshal(r.Errors)
		if err != nil {
			return nil, err
		}
		buf.WriteString(`"errors":`)
		buf.Write(encoded)
	}
	if r.Executed {
		if len(r.Errors) > 0 {
			buf.WriteByte(',')
		}
		encoded, err := json.Marshal(r.Data)
		if err != nil {
			return nil, err
		}
		buf.WriteString(`"data":`)
		buf.Write(encoded)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// Error is one GraphQL error.
type Error struct {
	Message    string              `json:"message"`
	Locations  []gqlerror.Location `json:"locations,omitempty"`
	Path       []any               `json:"path,omitempty"`
	Extensions map[string]any      `json:"extensions,omitempty"`
}

func newError(code types.ErrorCode, message string) *Error {
	return &Error{Message: message, Extensions: map[string]any{"code": string(code)}}
}

// requestError is a response for a request that did not execute.
func requestError(code types.ErrorCode, message string) *Response {
	return &Response{Errors: []*Error{newError(code, message)}}
}

// fromParser converts the parser's and validator's errors.
func fromParser(code types.ErrorCode, err error) *Response {
	var list gqlerror.List
	var single *gqlerror.Error
	switch {
	case errors.As(err, &list):
	case errors.As(err, &single):
		list = gqlerror.List{single}
	default:
		return requestError(code, err.Error())
	}
	out := &Response{}
	for i, item := range list {
		if i == maxErrors {
			break
		}
		out.Errors = append(out.Errors, &Error{
			Message:    item.Message,
			Locations:  item.Locations,
			Extensions: map[string]any{"code": string(code)},
		})
	}
	return out
}

// orderedMap is a JSON object that keeps its keys in insertion order, as a
// GraphQL result must keep the order of the selection.
type orderedMap struct {
	keys   []string
	values []any
}

func (m *orderedMap) set(key string, value any) {
	m.keys = append(m.keys, key)
	m.values = append(m.values, value)
}

func (m *orderedMap) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, key := range m.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		encodedValue, err := json.Marshal(m.values[i])
		if err != nil {
			return nil, err
		}
		buf.Write(encodedKey)
		buf.WriteByte(':')
		buf.Write(encodedValue)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

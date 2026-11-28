package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeMethodNotFound  = -32601
	CodeInvalidParams   = -32602
	CodeInternalError   = -32603
	CodeRequestCanceled = -32800
)

type ID struct {
	raw json.RawMessage
}

func NewID(raw json.RawMessage) (*ID, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var probe any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, err
	}
	switch probe.(type) {
	case string, float64:
		cpy := append(json.RawMessage(nil), raw...)
		return &ID{raw: cpy}, nil
	default:
		return nil, fmt.Errorf("unsupported JSON-RPC id type %T", probe)
	}
}

func (id *ID) UnmarshalJSON(raw []byte) error {
	got, err := NewID(raw)
	if err != nil {
		return err
	}
	if got == nil {
		id.raw = nil
		return nil
	}
	id.raw = got.raw
	return nil
}

func (id ID) MarshalJSON() ([]byte, error) {
	if len(id.raw) == 0 {
		return []byte("null"), nil
	}
	return append([]byte(nil), id.raw...), nil
}

func (id *ID) Key() string {
	if id == nil {
		return ""
	}
	return string(id.raw)
}

type IncomingMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *ID             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func DecodeIncoming(raw []byte) (IncomingMessage, error) {
	var msg IncomingMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return IncomingMessage{}, err
	}
	if msg.JSONRPC != "2.0" || msg.Method == "" {
		return IncomingMessage{}, errors.New("invalid JSON-RPC message")
	}
	return msg, nil
}

type ErrorObject struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type responseEnvelope struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      *ID          `json:"id"`
	Result  any          `json:"result,omitempty"`
	Error   *ErrorObject `json:"error,omitempty"`
}

func MarshalResult(id *ID, result any) ([]byte, error) {
	return json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func MarshalError(id *ID, code int, message string, data any) ([]byte, error) {
	return json.Marshal(responseEnvelope{JSONRPC: "2.0", ID: id, Error: &ErrorObject{Code: code, Message: message, Data: data}})
}

type notificationEnvelope struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

func MarshalNotification(method string, params any) ([]byte, error) {
	return json.Marshal(notificationEnvelope{JSONRPC: "2.0", Method: method, Params: params})
}

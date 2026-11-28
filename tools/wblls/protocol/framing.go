package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const DefaultMaxMessageSize = 64 * 1024 * 1024

func ReadMessage(r *bufio.Reader, maxSize int64) ([]byte, error) {
	if maxSize <= 0 {
		maxSize = DefaultMaxMessageSize
	}
	headers := map[string]string{}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && line == "" {
				return nil, io.EOF
			}
			return nil, fmt.Errorf("read LSP header: %w", err)
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("malformed LSP header %q", line)
		}
		headers[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	rawLength, ok := headers["content-length"]
	if !ok {
		return nil, errors.New("missing Content-Length")
	}
	length, err := strconv.ParseInt(rawLength, 10, 64)
	if err != nil || length < 0 {
		return nil, fmt.Errorf("invalid Content-Length %q", rawLength)
	}
	if length > maxSize {
		return nil, fmt.Errorf("LSP message too large: %d > %d", length, maxSize)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("read LSP body: %w", err)
	}
	return body, nil
}

func WriteMessage(w io.Writer, payload []byte) error {
	header := []byte("Content-Length: " + strconv.Itoa(len(payload)) + "\r\n\r\n")
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func EncodeMessage(payload []byte) []byte {
	var b bytes.Buffer
	_ = WriteMessage(&b, payload)
	return b.Bytes()
}

package resty

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type marshalPayload struct {
	A string `json:"a" xml:"a"`
}

type shortCallWriter struct {
	buf bytes.Buffer
}

func (w *shortCallWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := len(p) - 1
	w.buf.Write(p[:n])
	return n, nil
}

func TestInMemoryMarshalShortWrite(t *testing.T) {
	for name, marshal := range map[string]func(io.Writer, any) error{
		"json": InMemoryJSONMarshal,
		"xml":  InMemoryXMLMarshal,
	} {
		t.Run(name, func(t *testing.T) {
			err := marshal(&shortCallWriter{}, marshalPayload{A: "b"})
			if !errors.Is(err, io.ErrShortWrite) {
				t.Errorf("got %v, want io.ErrShortWrite", err)
			}
		})
	}
}

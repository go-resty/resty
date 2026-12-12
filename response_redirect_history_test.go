// Copyright (c) 2015-present Jeevanandam M (jeeva@myjeeva.com), All rights reserved.
// resty source code and usage is governed by a MIT style
// license that can be found in the LICENSE file.
// SPDX-License-Identifier: MIT

package resty

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRedirectHistoryWithOptionalResponseRequest(t *testing.T) {
	c := New().SetTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	}))
	defer c.Close()
	res, err := c.R().Get("https://example.invalid/result")
	if err != nil {
		t.Fatal(err)
	}
	history := res.RedirectHistory()
	if len(history) != 1 || history[0].StatusCode != http.StatusOK || history[0].URL != "" {
		t.Fatalf("expected one entry with status and unknown URL, got %+v", history)
	}
}

func TestRedirectHistoryWithOptionalRequestURL(t *testing.T) {
	prior := &http.Response{
		StatusCode: http.StatusTemporaryRedirect,
		Request:    &http.Request{URL: &url.URL{Path: "/start"}},
	}
	res := &Response{RawResponse: &http.Response{
		StatusCode: http.StatusOK,
		Request:    &http.Request{Response: prior},
	}}
	history := res.RedirectHistory()
	if len(history) != 2 || history[0].StatusCode != http.StatusOK || history[0].URL != "" ||
		history[1].StatusCode != http.StatusTemporaryRedirect || history[1].URL != "/start" {
		t.Fatalf("expected the original history with an empty unknown URL, got %#v", history)
	}
}

func TestRedirectHistoryWithoutRawResponse(t *testing.T) {
	res := &Response{}
	if history := res.RedirectHistory(); history != nil {
		t.Fatalf("expected nil history with no HTTP response, got %+v", history)
	}
}

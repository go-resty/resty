// Copyright (c) 2015-present Jeevanandam M (jeeva@myjeeva.com), All rights reserved.
// resty source code and usage is governed by a MIT style
// license that can be found in the LICENSE file.
// SPDX-License-Identifier: MIT

package resty

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Check to make sure the functions added to add conditionals work
func TestRetryConditionalGet(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()
	attemptCount := 1
	externalCounter := 0

	// This check should pass on first run, and let the response through
	check := RetryConditionFunc(func(*Response, error) bool {
		externalCounter++
		return attemptCount != externalCounter
	})

	client := dcnl()
	resp, err := client.R().
		AddRetryConditions(check).
		SetRetryCount(2).
		SetQueryParam("request_no", strconv.FormatInt(time.Now().Unix(), 10)).
		Get(ts.URL + "/")

	assertError(t, err)
	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, "200 OK", resp.Status())
	assertEqual(t, "TestGet: text response", resp.String())
	assertEqual(t, externalCounter, attemptCount)

	logResponse(t, resp)
}

func TestRequestConditionalGet(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	externalCounter := 0
	// This check should pass on first run, and let the response through
	check := RetryConditionFunc(func(r *Response, _ error) bool {
		externalCounter++
		return false
	})

	// Clear the default client.
	c, lb := dcldb()

	resp, err := c.R().
		SetDebug(true).
		AddRetryConditions(check).
		SetRetryCount(1).
		SetRetryWaitTime(50*time.Millisecond).
		SetRetryMaxWaitTime(1*time.Second).
		SetQueryParam("request_no", strconv.FormatInt(time.Now().Unix(), 10)).
		Get(ts.URL + "/")

	assertError(t, err)
	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, "200 OK", resp.Status())
	assertEqual(t, "TestGet: text response", resp.String())
	assertEqual(t, 1, resp.Request.Attempt)
	assertEqual(t, 1, externalCounter)
	assertTrue(t, strings.Contains(lb.String(), "CORRELATION ID:"), "expected debug log with correlation ID")

	logResponse(t, resp)
}

func TestClientRetryGetWithTimeout(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	c := dcnl().
		SetTimeout(50 * time.Millisecond).
		SetRetryCount(3)

	resp, err := c.R().Get(ts.URL + "/set-retrycount-test")
	assertEqual(t, "", resp.Status())
	assertEqual(t, "", resp.Proto())
	assertEqual(t, 0, resp.StatusCode())
	assertEqual(t, 0, len(resp.Cookies()))
	assertEqual(t, 0, len(resp.Header()))
	assertErrorIs(t, context.DeadlineExceeded, err, "expected context deadline exceeded error")
}

func TestClientRetryWithMinAndMaxWaitTime(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 5
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times that do not intersect with default ones
	retryWaitTime := 10 * time.Millisecond
	retryMaxWaitTime := 100 * time.Millisecond

	c, lb := dcldb()

	c.SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().SetDebug(true).Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	assertTrue(t, strings.Contains(lb.String(), "CORRELATION ID:"), "expected debug log with correlation ID")

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < retryWaitTime-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), retryWaitTime.Seconds(), i)
		}
		if slept > retryMaxWaitTime+5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s > max (%f) before retry %d", slept.Seconds(), retryMaxWaitTime.Seconds(), i)
		}
	}
}

func TestClientRetryWaitMaxInfinite(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 5
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times that do not intersect with default ones
	retryWaitTime := time.Duration(10) * time.Millisecond
	retryMaxWaitTime := time.Duration(-1.0) // negative value

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < retryWaitTime-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), retryWaitTime.Seconds(), i)
		}
	}
}

func TestClientRetryWaitMaxMinimum(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	const retryMaxWaitTime = time.Nanosecond // minimal duration value

	c := dcnl().
		SetRetryCount(1).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		AddRetryConditions(func(*Response, error) bool { return true })
	_, err := c.R().Get(ts.URL + "/set-retrywaittime-test")
	assertError(t, err)
}

func TestClientRetryDelayStrategyFuncError(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	attempt := 0
	retryCount := 5
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times that do not intersect with default ones
	retryWaitTime := 50 * time.Millisecond
	retryMaxWaitTime := 150 * time.Millisecond

	retryDelayStrategyFunc := func(res *Response, err error) (time.Duration, error) {
		return 0, errors.New("quota exceeded")
	}

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		SetRetryDelayStrategy(retryDelayStrategyFunc).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[attempt] = parseTimeSleptFromResponse(r.String())
				attempt++
				return true
			},
		)

	_, err := c.R().Get(ts.URL + "/set-retrywaittime-test")

	// 1 attempts were made
	assertEqual(t, 1, attempt)

	// non-nil error was returned
	assertNotNil(t, err)
}

func TestRetryCallbacksReceiveAttemptError(t *testing.T) {
	transportErr := errors.New("transport failed")
	strategyErr := errors.New("retry strategy failed")
	for _, tt := range []struct {
		name        string
		attemptErr  error
		strategyErr error
	}{
		{name: "transport error", attemptErr: transportErr},
		{name: "HTTP status without error"},
		{name: "strategy error", attemptErr: transportErr, strategyErr: strategyErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attempts := 0
			callbackCalls := make(map[string]int)
			checkError := func(name string, err error) {
				t.Helper()
				callbackCalls[name]++
				assertErrorIs(t, tt.attemptErr, err, name)
			}
			c := dcnl().
				SetRetryCount(1).
				SetTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
					attempts++
					status := http.StatusOK
					if attempts == 1 {
						if tt.attemptErr != nil {
							return nil, tt.attemptErr
						}
						status = http.StatusServiceUnavailable
					}
					return &http.Response{
						StatusCode: status,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("ok")),
						Request:    req,
					}, nil
				})).
				AddRetryConditions(func(_ *Response, err error) bool {
					checkError("condition", err)
					return true
				}).
				AddRetryHooks(func(_ *Response, err error) {
					checkError("client hook", err)
				}).
				SetRetryDelayStrategy(func(_ *Response, err error) (time.Duration, error) {
					checkError("strategy", err)
					return 0, tt.strategyErr
				})
			defer c.Close()

			resp, err := c.R().
				AddRetryHooks(func(_ *Response, err error) {
					checkError("request hook", err)
				}).Get("http://example.test")

			for _, name := range []string{"condition", "client hook", "request hook", "strategy"} {
				assertEqual(t, 1, callbackCalls[name], name)
			}
			if tt.strategyErr != nil {
				assertEqual(t, 1, attempts)
				assertErrorIs(t, tt.strategyErr, err)
				assertErrorIs(t, transportErr, err)
			} else {
				assertEqual(t, 2, attempts)
				assertNil(t, err)
				assertEqual(t, http.StatusOK, resp.StatusCode())
				assertEqual(t, "ok", resp.String())
			}
		})
	}
}

func TestRetryMultipartResetErrorStopsRetry(t *testing.T) {
	transportErr := errors.New("transport failed")
	attempts := 0
	c := dcnl().
		SetRetryCount(1).
		SetTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			_, err := io.Copy(io.Discard, req.Body)
			assertNil(t, err)
			assertNil(t, req.Body.Close())
			return nil, transportErr
		})).
		AddRetryConditions(func(_ *Response, err error) bool {
			assertErrorIs(t, transportErr, err)
			return true
		}).
		AddRetryHooks(func(*Response, error) {
			t.Error("retry hook called after multipart reset failed")
		}).
		SetRetryDelayStrategy(func(*Response, error) (time.Duration, error) {
			t.Error("retry strategy called after multipart reset failed")
			return 0, nil
		})
	defer c.Close()

	_, err := c.R().
		SetFileReader("file", "test.txt", &failingSeeker{reader: bytes.NewReader([]byte("test"))}).
		Put("http://example.test")

	assertEqual(t, 1, attempts)
	assertErrorIs(t, errSeekFailure, err)
}

func TestClientRetryDelayStrategyFunc(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 10
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times to constant delay
	retryWaitTime := 50 * time.Millisecond
	retryMaxWaitTime := 50 * time.Millisecond

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		SetRetryDelayStrategy(RetryConstantDelayStrategy(50 * time.Microsecond)).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < retryWaitTime-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), retryWaitTime.Seconds(), i)
		}
		if retryMaxWaitTime+5*time.Millisecond < slept {
			t.Logf("Client has slept %f seconds which is max < s (%f) before retry %d", slept.Seconds(), retryMaxWaitTime.Seconds(), i)
		}
	}
}

func TestRequestRetryDelayStrategyFunc(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 10
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times to constant delay
	retryWaitTime := 50 * time.Millisecond
	retryMaxWaitTime := 50 * time.Millisecond

	c := dcnl()

	res, _ := c.R().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		SetRetryDelayStrategy(RetryConstantDelayStrategy(50 * time.Microsecond)).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		).
		Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < retryWaitTime-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), retryWaitTime.Seconds(), i)
		}
		if retryMaxWaitTime+5*time.Millisecond < slept {
			t.Logf("Client has slept %f seconds which is max < s (%f) before retry %d", slept.Seconds(), retryMaxWaitTime.Seconds(), i)
		}
	}
}

func TestClientRetryDelayStrategyWaitTooShort(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 5
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times that do not intersect with default ones
	retryWaitTime := 50 * time.Millisecond
	retryMaxWaitTime := 150 * time.Millisecond

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		SetRetryDelayStrategy(RetryConstantDelayStrategy(10 * time.Microsecond)).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < retryWaitTime-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), retryWaitTime.Seconds(), i)
		}
		if retryWaitTime+5*time.Millisecond < slept {
			t.Logf("Client has slept %f seconds which is min < s (%f) before retry %d", slept.Seconds(), retryWaitTime.Seconds(), i)
		}
	}
}

func TestClientRetryDelayStrategyWaitTooLong(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 5
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times that do not intersect with default ones
	retryWaitTime := 10 * time.Millisecond
	retryMaxWaitTime := 50 * time.Millisecond

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		SetRetryDelayStrategy(RetryConstantDelayStrategy(1 * time.Second)).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	// retryCount+1 == attempt attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < retryMaxWaitTime-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < max (%f) before retry %d", slept.Seconds(), retryMaxWaitTime.Seconds(), i)
		}
		if retryMaxWaitTime+5*time.Millisecond < slept {
			t.Logf("Client has slept %f seconds which is max < s (%f) before retry %d", slept.Seconds(), retryMaxWaitTime.Seconds(), i)
		}
	}
}

func TestClientRetryCancel(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 5
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times that do not intersect with default ones
	retryWaitTime := 100 * time.Millisecond
	retryMaxWaitTime := 200 * time.Millisecond

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryMaxWaitTime).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)

	timeout := 100 * time.Millisecond

	ctx, cancelFunc := context.WithTimeout(context.Background(), timeout)
	req := c.R().SetContext(ctx)
	_, _ = req.Get(ts.URL + "/set-retrywaittime-test")

	// 1 attempts were made
	assertEqual(t, 1, req.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	// Second attempt should be interrupted on context timeout
	if time.Duration(retryIntervals[1]) > timeout {
		t.Errorf("Client didn't awake on context cancel")
	}
	cancelFunc()
}

func TestClientRetryPost(t *testing.T) {
	ts := createPostServer(t)
	defer ts.Close()

	usersmap := map[string]any{
		"user1": map[string]any{"FirstName": "firstname1", "LastName": "lastname1", "ZipCode": "10001"},
	}

	var users []map[string]any
	users = append(users, usersmap)

	c := dcnl()
	c.SetRetryCount(3)
	c.AddRetryConditions(RetryConditionFunc(func(r *Response, _ error) bool {
		return r.StatusCode() >= http.StatusInternalServerError
	}))

	resp, _ := c.R().
		SetBody(&users).
		Post(ts.URL + "/usersmap?status=500")

	if resp != nil {
		if resp.StatusCode() == http.StatusInternalServerError {
			t.Logf("Got response body: %s", resp.String())
			var usersResponse []map[string]any
			err := json.Unmarshal(resp.Bytes(), &usersResponse)
			assertError(t, err)

			if !reflect.DeepEqual(users, usersResponse) {
				t.Errorf("Expected request body to be echoed back as response body. Instead got: %s", resp.String())
			}

			return
		}
		t.Errorf("Got unexpected response code: %d with body: %s", resp.StatusCode(), resp.String())
	}
}

func TestClientRetryErrorRecover(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	c := dcnl().
		SetRetryCount(2).
		SetResultError(AuthError{}).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				err, ok := r.ResultError().(*AuthError)
				retry := ok && r.StatusCode() == 429 && err.Message == "too many"
				return retry
			},
		)

	resp, err := c.R().
		SetHeader(hdrContentTypeKey, "application/json; charset=utf-8").
		SetJSONEscapeHTML(false).
		SetResult(AuthSuccess{}).
		Get(ts.URL + "/set-retry-error-recover")

	assertError(t, err)

	authSuccess := resp.Result().(*AuthSuccess)

	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, "hello", authSuccess.Message)

	assertNil(t, resp.ResultError())
}

func TestClientRetryCountWithTimeout(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	attempt := 0

	c := dcnl().
		SetTimeout(50 * time.Millisecond).
		SetRetryCount(1).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				attempt++
				return true
			},
		)

	resp, err := c.R().Get(ts.URL + "/set-retrycount-test")
	assertEqual(t, "", resp.Status())
	assertEqual(t, "", resp.Proto())
	assertEqual(t, 0, resp.StatusCode())
	assertEqual(t, 0, len(resp.Cookies()))
	assertEqual(t, 0, len(resp.Header()))
	assertEqual(t, 2, resp.Request.Attempt)
	assertErrorIs(t, context.DeadlineExceeded, err, "expected context deadline exceeded error")
}

func TestClientRetryTooManyRequestsAndRecover(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	c := dcnl().
		SetTimeout(time.Second * 1).
		SetRetryCount(2)

	resp, err := c.R().
		SetHeader(hdrContentTypeKey, "application/json; charset=utf-8").
		SetJSONEscapeHTML(false).
		SetResult(AuthSuccess{}).
		SetTimeout(10 * time.Millisecond).
		AddRetryConditions(RetryConditionStatusTooManyRequests).
		Get(ts.URL + "/set-retry-error-recover")

	assertError(t, err)

	authSuccess := resp.Result().(*AuthSuccess)

	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, "hello", authSuccess.Message)

	assertNil(t, resp.ResultError())
}

func TestClientRetryHookWithTimeout(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	hookCalledCount := 0

	retryHook := func(r *Response, _ error) {
		hookCalledCount++
	}

	retryCount := 3

	c := dcnl().
		SetRetryCount(retryCount).
		SetTimeout(50 * time.Millisecond).
		AddRetryHooks(retryHook)

	// Since reflect.DeepEqual can not compare two functions
	// just compare pointers of the two hooks
	originHookPointer := reflect.ValueOf(retryHook).Pointer()
	getterHookPointer := reflect.ValueOf(c.RetryHooks()[0]).Pointer()

	assertEqual(t, originHookPointer, getterHookPointer)

	resp, err := c.R().Get(ts.URL + "/set-retrycount-test")
	assertEqual(t, "", resp.Status())
	assertEqual(t, "", resp.Proto())
	assertEqual(t, 0, resp.StatusCode())
	assertEqual(t, 0, len(resp.Cookies()))
	assertEqual(t, 0, len(resp.Header()))

	assertEqual(t, retryCount+1, resp.Request.Attempt)
	assertEqual(t, 3, hookCalledCount)
	assertErrorIs(t, context.DeadlineExceeded, err, "expected context deadline exceeded error")
}

var errSeekFailure = fmt.Errorf("failing seek test")

type failingSeeker struct {
	reader *bytes.Reader
}

func (f failingSeeker) Read(b []byte) (n int, err error) {
	return f.reader.Read(b)
}

func (f failingSeeker) Seek(offset int64, whence int) (int64, error) {
	if offset == 0 && whence == io.SeekStart {
		return 0, errSeekFailure
	}

	return f.reader.Seek(offset, whence)
}

func TestResetMultipartReaderSeekStartError(t *testing.T) {
	ts := createFileUploadServer(t)
	defer ts.Close()

	testSeeker := &failingSeeker{
		bytes.NewReader([]byte("test")),
	}

	c := dcnl().
		SetRetryCount(2).
		SetTimeout(200 * time.Millisecond).
		AddRetryConditions(RetryConditionStatus5XX)

	resp, err := c.R().
		SetFileReader("name", "filename", testSeeker).
		Put(ts.URL + "/set-reset-multipart-readers-test")

	assertEqual(t, 500, resp.StatusCode())
	assertEqual(t, err.Error(), errSeekFailure.Error())
}

func TestClientResetMultipartReaders(t *testing.T) {
	ts := createFileUploadServer(t)
	defer ts.Close()

	str := "test"
	buf := []byte(str)

	bufReader := bytes.NewReader(buf)
	bufCpy := make([]byte, len(buf))

	c := dcnl().
		SetRetryCount(2).
		SetTimeout(time.Second * 3).
		AddRetryHooks(
			func(response *Response, _ error) {
				read, err := bufReader.Read(bufCpy)

				assertNil(t, err)
				assertEqual(t, len(buf), read)
				assertEqual(t, str, string(bufCpy))
			},
		)

	resp, err := c.R().
		SetFileReader("name", "filename", bufReader).
		Put(ts.URL + "/set-reset-multipart-readers-test")

	assertEqual(t, 500, resp.StatusCode())
	assertNil(t, err)
}

func TestRequestResetMultipartReaders(t *testing.T) {
	ts := createFileUploadServer(t)
	defer ts.Close()

	str := "test"
	buf := []byte(str)

	bufReader := bytes.NewReader(buf)
	bufCpy := make([]byte, len(buf))

	c := dcnl().
		SetTimeout(time.Second * 3).
		AddRetryHooks(
			func(response *Response, _ error) {
				read, err := bufReader.Read(bufCpy)

				assertNil(t, err)
				assertEqual(t, len(buf), read)
				assertEqual(t, str, string(bufCpy))
			},
		)

	req := c.R().
		SetRetryCount(2).
		SetFileReader("name", "filename", bufReader)
	resp, err := req.Put(ts.URL + "/set-reset-multipart-readers-test")

	assertEqual(t, 500, resp.StatusCode())
	assertNil(t, err)
}

func TestParseRetryAfterHeader(t *testing.T) {
	testStaticTime(t)

	tests := []struct {
		name   string
		header string
		sleep  time.Duration
		ok     bool
	}{
		{"seconds", "2", time.Second * 2, true},
		{"date", "Fri, 31 Dec 1999 23:59:59 GMT", time.Second * 2, true},
		{"rfc850-date", "Friday, 31-Dec-99 23:59:59 GMT", time.Second * 2, true},
		{"asctime-date", "Fri Dec 31 23:59:59 1999", time.Second * 2, true},
		{"past-rfc850-date", "Friday, 31-Dec-99 23:59:00 GMT", 0, true},
		{"past-asctime-date", "Fri Dec 31 23:59:00 1999", 0, true},
		{"past-date", "Fri, 31 Dec 1999 23:59:00 GMT", 0, true},
		{"current-date", "Fri, 31 Dec 1999 23:59:57 GMT", 0, true},
		{"two-headers", "3", time.Second * 3, true},
		{"empty", "", 0, false},
		{"negative", "-2", 0, false},
		{"bad-date", "Fri, 32 Dec 1999 23:59:59 GMT", 0, false},
		{"bad-date-format", "badbadbad", 0, false},
		{"overflow-seconds", "9223372037", time.Duration(math.MaxInt64), true},
		{"overflow-date", "Fri, 31 Dec 2293 23:59:59 GMT", time.Duration(math.MaxInt64), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sleep, ok := parseRetryAfterHeader(test.header)
			if ok != test.ok {
				t.Errorf("expected ok=%t, got ok=%t", test.ok, ok)
			}
			if sleep != test.sleep {
				t.Errorf("expected sleep=%v, got sleep=%v", test.sleep, sleep)
			}
		})
	}
}

func TestParseRetryAfterHeaderDateNowMovesForward(t *testing.T) {
	retryAt, err := time.Parse(time.RFC1123, "Fri, 31 Dec 1999 23:59:59 GMT")
	assertNil(t, err)

	callCount := 0
	// Simulate the clock moving forward between the past-check and Sub call.
	timeNow = func() time.Time {
		callCount++
		if callCount == 1 {
			return retryAt.Add(-1 * time.Second)
		}
		return retryAt.Add(1 * time.Second)
	}
	t.Cleanup(func() {
		timeNow = time.Now
	})

	sleep, ok := parseRetryAfterHeader("Fri, 31 Dec 1999 23:59:59 GMT")
	assertTrue(t, ok)
	assertEqual(t, time.Duration(0), sleep)
	assertEqual(t, 2, callCount)
}

func TestRequestRetryAfterDateNowMovesForward(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			retryAt := time.Date(1999, time.December, 31, 23, 59, 59, 0, time.UTC)
			clockCalls := 0
			timeNow = func() time.Time {
				clockCalls++
				if clockCalls == 1 {
					return retryAt
				}
				return retryAt.Add(time.Nanosecond)
			}
			t.Cleanup(func() { timeNow = time.Now })

			var attempts atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set(hdrRetryAfterKey, retryAt.Format(http.TimeFormat))
					w.WriteHeader(status)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer ts.Close()

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			resp, err := dcnl().R().SetContext(ctx).SetRetryCount(1).
				AddRetryConditions(RetryConditionStatusTooManyRequests, RetryConditionStatus5XX).
				Get(ts.URL)
			assertNil(t, err)
			assertEqual(t, http.StatusOK, resp.StatusCode())
			assertEqual(t, int32(2), attempts.Load())
		})
	}
}

func TestRequestRetryTooManyRequestsHeaderRetryAfter(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	c := dcnl().
		AddRetryConditions(RetryConditionStatusTooManyRequests)

	resp, err := c.R().
		SetRetryCount(2).
		SetHeader(hdrContentTypeKey, "application/json; charset=utf-8").
		SetResult(AuthSuccess{}).
		Get(ts.URL + "/retry-after-delay")

	assertError(t, err)

	authSuccess := resp.Result().(*AuthSuccess)

	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, "hello", authSuccess.Message)

	assertNil(t, resp.ResultError())
}

func TestRetryDefaultConditions(t *testing.T) {
	t.Run("redirect error", func(t *testing.T) {
		ts := createRedirectServer(t)
		defer ts.Close()

		_, err := dcnl().R().
			SetRetryCount(2).
			Get(ts.URL + "/redirect-1")

		assertNotNil(t, err)
		assertTrue(t, (err.Error() == `Get "/redirect-11": stopped after 10 redirects`))
	})

	t.Run("invalid scheme error", func(t *testing.T) {
		ts := createGetServer(t)
		defer ts.Close()

		c := dcnl().SetBaseURL(strings.Replace(ts.URL, "http", "ftp", 1))

		_, err := c.R().
			SetRetryCount(2).
			Get("/")
		assertNotNil(t, err)
		assertTrue(t, strings.Contains(err.Error(), `unsupported protocol scheme "ftp"`),
			"expected unsupported protocol scheme error")
	})

	t.Run("invalid header error", func(t *testing.T) {
		ts := createGetServer(t)
		defer ts.Close()

		_, err := dcnl().R().
			SetRetryCount(2).
			SetHeader("Header-Name", "bad header value \033").
			Get(ts.URL + "/")
		assertNotNil(t, err)
		assertTrue(t, strings.Contains(err.Error(), "net/http: invalid header field value"),
			"expected invalid header field value error")

		_, err = dcnl().R().
			SetRetryCount(2).
			SetHeader("Header-Name\033", "bad header value").
			Get(ts.URL + "/")
		assertNotNil(t, err)
		assertTrue(t, strings.Contains(err.Error(), "net/http: invalid header field name"),
			"expected invalid header field name error")
	})

	t.Run("nil values", func(t *testing.T) {
		result := isDoNotRetryError(nil)
		assertFalse(t, result)
	})
}

func TestRequestRetryPutIoReadSeekerForBuffer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		assertError(t, err)
		assertEqual(t, 12, len(b))
		assertEqual(t, "body content", string(b))
		w.WriteHeader(http.StatusInternalServerError)
	}))

	c := dcnl().
		AddRetryConditions(
			func(r *Response, err error) bool {
				return err != nil || r.StatusCode() > 499
			},
		).
		SetRetryCount(3).
		SetRetryAllowNonIdempotent(true)

	assertTrue(t, c.IsRetryAllowNonIdempotent(), "expected AllowNonIdempotentRetry to be true")

	buf := bytes.NewBuffer([]byte("body content"))
	resp, err := c.R().
		SetBody(buf).
		SetMethodGetAllowPayload(false).
		Put(srv.URL)

	assertNil(t, err)
	assertEqual(t, 4, resp.Request.Attempt)
	assertEqual(t, http.StatusInternalServerError, resp.StatusCode())
	assertEqual(t, "", resp.String())
}

func TestRequestRetryPostIoReadSeeker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		assertError(t, err)
		assertEqual(t, 12, len(b))
		assertEqual(t, "body content", string(b))
		w.WriteHeader(http.StatusInternalServerError)
	}))

	c := dcnl().
		AddRetryConditions(
			func(r *Response, err error) bool {
				return err != nil || r.StatusCode() > 499
			},
		).
		SetRetryCount(3).
		SetRetryAllowNonIdempotent(false)

	assertFalse(t, c.IsRetryAllowNonIdempotent())

	resp, err := c.R().
		SetBody([]byte("body content")).
		SetRetryAllowNonIdempotent(true).
		Post(srv.URL)

	assertNil(t, err)
	assertEqual(t, 4, resp.Request.Attempt)
	assertEqual(t, http.StatusInternalServerError, resp.StatusCode())
	assertEqual(t, "", resp.String())
}

// TestRequestRetryNonSeekableReaderReturnsError ensures that when the request
// body is a non-seekable io.Reader (e.g. a streaming reader, a pipe, or any
// reader that cannot rewind), Resty stops after the first attempt and returns
// ErrReaderNotSeekable instead of silently retrying the request with an empty
// body.
//
// This mirrors TestRetryNonSeekableReaderWithoutFactoryReturnsError which
// covers the same guarantee for multipart bodies (see PR #1133).
func TestRequestRetryNonSeekableReaderReturnsError(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	payload := "the-original-request-body"
	// bytes.Buffer implements io.Reader but not io.Seeker. We wrap it to be
	// explicit about the test intent: this is a non-seekable streaming body.
	body := &nonSeekableReader{r: bytes.NewBufferString(payload)}

	c := dcnl().AddRetryConditions(func(r *Response, err error) bool {
		return r != nil && r.StatusCode() == http.StatusServiceUnavailable
	})

	_, err := c.R().
		SetRetryCount(2).
		SetRetryWaitTime(10 * time.Millisecond).
		SetRetryAllowNonIdempotent(true).
		SetBody(body).
		Post(srv.URL)

	assertErrorIs(t, ErrReaderNotSeekable, err)
	assertEqual(t, int32(1), atomic.LoadInt32(&attempts))
}

func TestRequestRetryReadSeekerReturnsSeekError(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	seekErr := errors.New("seek failed")
	body := &seekErrorReader{
		r:   strings.NewReader("the-original-request-body"),
		err: seekErr,
	}

	c := dcnl().AddRetryConditions(func(r *Response, err error) bool {
		return r != nil && r.StatusCode() == http.StatusServiceUnavailable
	})

	_, err := c.R().
		SetRetryCount(2).
		SetRetryWaitTime(10 * time.Millisecond).
		SetRetryAllowNonIdempotent(true).
		SetBody(body).
		Post(srv.URL)

	assertErrorIs(t, seekErr, err)
	assertEqual(t, int32(1), atomic.LoadInt32(&attempts))
}

// nonSeekableReader hides any seek/rewind capability of the underlying reader,
// simulating a user-provided streaming body (pipe, network stream, decompressing
// reader, etc.).
type nonSeekableReader struct {
	r io.Reader
}

func (n *nonSeekableReader) Read(p []byte) (int, error) {
	return n.r.Read(p)
}

type seekErrorReader struct {
	r   io.Reader
	err error
}

func (s *seekErrorReader) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

func (s *seekErrorReader) Seek(int64, int) (int64, error) {
	return 0, s.err
}

func TestRequestRetryHooks(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	hookFunc := func(msg string) RetryHookFunc {
		return func(res *Response, err error) {
			res.Request.log.Debugf(msg)
		}
	}

	c, lb := dcldb()
	c.AddRetryConditions(func(r *Response, err error) bool {
		return true
	}).
		AddRetryHooks(
			hookFunc("This is client hook1"),
			hookFunc("This is client hook2"),
		)

	_, _ = c.R().
		SetRetryCount(1).
		AddRetryHooks(hookFunc("This is request hook1")).
		SetRetryHooks(hookFunc("This is request overwrite hook1")).
		Get("/set-retrycount-test")

	debugLog := lb.String()
	assertFalse(t, strings.Contains(debugLog, "This is client hook1"))
	assertFalse(t, strings.Contains(debugLog, "This is client hook2"))
	assertFalse(t, strings.Contains(debugLog, "This is request hook1"))
	assertTrue(t, strings.Contains(debugLog, "This is request overwrite hook1"),
		"expected to find request overwrite hook log")
}

func TestRequestSetRetryConditions(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	condFunc := func(fn func() bool) RetryConditionFunc {
		return func(r *Response, err error) bool {
			return fn()
		}
	}

	c := dcnl().
		AddRetryConditions(
			condFunc(func() bool { return true }),
			condFunc(func() bool { return true }),
		)

	res, _ := c.R().
		SetRetryCount(2).
		SetRetryConditions(condFunc(func() bool { return false })). // disable retry with overwrite condition
		Get("/set-retrycount-test")

	assertEqual(t, 1, res.Request.Attempt)
}

func TestRequestRetryQueryParamsGH938(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	expectedQueryParams := "foo=baz&foo=bar&foo=bar"

	c := dcnl().
		SetBaseURL(ts.URL).
		SetRetryCount(5).
		SetRetryWaitTime(10 * time.Millisecond).
		SetRetryMaxWaitTime(20 * time.Millisecond).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				assertEqual(t, expectedQueryParams, r.Request.RawRequest.URL.RawQuery)
				return true // always retry
			},
		)

	_, _ = c.R().
		SetQueryParamsFromValues(map[string][]string{
			"foo": {
				"baz",
				"bar",
				"bar",
			},
		}).
		Get("/set-retrycount-test")
}

func TestRetryConstantDelayStrategyReturnsGivenDelay(t *testing.T) {
	d := 250 * time.Millisecond
	strat := RetryConstantDelayStrategy(d)

	got, err := strat(nil, nil)
	assertNil(t, err)
	assertEqual(t, d, got)
}

func TestRetryConstantDelayStrategyZeroAndNegative(t *testing.T) {
	// zero duration
	strategyZero := RetryConstantDelayStrategy(0)
	d, err := strategyZero(nil, nil)
	assertNil(t, err)
	assertEqual(t, time.Duration(0), d)

	// negative duration (function should faithfully return what was provided)
	neg := -5 * time.Second
	strategyNeg := RetryConstantDelayStrategy(neg)
	d, err = strategyNeg(nil, nil)
	assertNil(t, err)
	assertEqual(t, neg, d)
}

func TestRetryConstantDelayUsingMinAndMaxWaitTime(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 10
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times to constant delay
	constantDelay := 20 * time.Millisecond

	c := dcnl().
		SetRetryCount(retryCount).
		SetRetryWaitTime(constantDelay).
		SetRetryMaxWaitTime(constantDelay).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().
		Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	assertNil(t, c.RetryDelayStrategy())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < constantDelay-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), constantDelay.Seconds(), i)
		}
		if constantDelay+5*time.Millisecond < slept {
			t.Logf("Client has slept %f seconds which is max < s (%f) before retry %d", slept.Seconds(), constantDelay.Seconds(), i)
		}
	}
}

func TestRetryConstantDelayUsingStrategy(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	retryCount := 10
	retryIntervals := make([]uint64, retryCount+1)

	// Set retry wait times to constant delay
	constantDelay := 20 * time.Millisecond

	c := dcnl().
		SetRetryCount(retryCount).
		AddRetryConditions(
			func(r *Response, _ error) bool {
				retryIntervals[r.Request.Attempt-1] = parseTimeSleptFromResponse(r.String())
				return true
			},
		)
	res, _ := c.R().
		SetRetryDelayStrategy(RetryConstantDelayStrategy(constantDelay)).
		Get(ts.URL + "/set-retrywaittime-test")

	retryIntervals[res.Request.Attempt-1] = parseTimeSleptFromResponse(res.String())

	assertNil(t, c.RetryDelayStrategy())

	// retryCount+1 == attempts were made
	assertEqual(t, retryCount+1, res.Request.Attempt)

	// Initial attempt has 0 time slept since last request
	assertEqual(t, retryIntervals[0], uint64(0))

	for i := 1; i < len(retryIntervals); i++ {
		slept := time.Duration(retryIntervals[i])
		// Ensure that client has slept some duration between
		// waitTime and maxWaitTime for consequent requests
		if slept < constantDelay-5*time.Millisecond {
			t.Logf("Client has slept %f seconds which is s < min (%f) before retry %d", slept.Seconds(), constantDelay.Seconds(), i)
		}
		if constantDelay+5*time.Millisecond < slept {
			t.Logf("Client has slept %f seconds which is max < s (%f) before retry %d", slept.Seconds(), constantDelay.Seconds(), i)
		}
	}
}

func TestRetryCoverage(t *testing.T) {
	t.Run("apply retry default min and max value", func(t *testing.T) {
		backoff1 := newBackoffWithJitter(0, 0)
		assertEqual(t, time.Duration(0), backoff1.min)
		assertEqual(t, time.Duration(0), backoff1.max)
		assertEqual(t, time.Duration(0), backoff1.balanceMinMax(0))

		backoff2 := newBackoffWithJitter(100, 0)
		assertEqual(t, time.Duration(100), backoff2.min)
		assertEqual(t, defaultMaxWaitTime, backoff2.max)

		backoff := newBackoffWithJitter(-1, 0)
		assertEqual(t, defaultWaitTime, backoff.min)
		assertEqual(t, defaultMaxWaitTime, backoff.max)

		dur1 := backoff.balanceMinMax(0)
		assertEqual(t, 2*time.Second, dur1)

		dur2 := backoff.balanceMinMax(4 * time.Second)
		assertEqual(t, 2*time.Second, dur2)
	})

	t.Run("retry condition nil response", func(t *testing.T) {
		result := RetryConditionStatusTooManyRequests(nil, nil)
		assertFalse(t, result, "expected no retry for nil response")

		result = RetryConditionStatus5XX(nil, nil)
		assertFalse(t, result, "expected no retry for nil response")

		result = RetryConditionStatusZero(nil, nil)
		assertFalse(t, result, "expected no retry for nil response")
	})

	t.Run("mock tls cert error", func(t *testing.T) {
		certError := tls.CertificateVerificationError{}
		result1 := isDoNotRetryError(&certError)
		assertFalse(t, result1, "expected no retry for tls.CertificateVerificationError")
	})
}

func parseTimeSleptFromResponse(v string) uint64 {
	timeSlept, _ := strconv.ParseUint(v, 10, 64)
	return timeSlept
}

func testStaticTime(t *testing.T) {
	timeNow = func() time.Time {
		now, err := time.Parse(time.RFC1123, "Fri, 31 Dec 1999 23:59:57 GMT")
		if err != nil {
			panic(err)
		}
		return now
	}
	t.Cleanup(func() {
		timeNow = time.Now
	})
}

func TestTraceInfoRetryCalculation(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	var attempts []TraceInfo
	var firstAttemptTrace *clientTrace
	c := dcnl().
		SetTrace(true).
		SetRetryCount(2).
		SetRetryWaitTime(50 * time.Millisecond).
		SetRetryMaxWaitTime(50 * time.Millisecond).
		AddRetryConditions(func(r *Response, err error) bool {
			return r.StatusCode() == http.StatusTooManyRequests
		}).
		AddRetryHooks(func(r *Response, err error) {
			ti := r.Request.TraceInfo()
			attempts = append(attempts, ti)
			if firstAttemptTrace == nil {
				firstAttemptTrace = r.Request.trace
			}
		})

	resp, err := c.R().Get(ts.URL + "/set-retry-error-recover")
	assertNil(t, err)
	assertNotNil(t, resp)

	assertEqual(t, 1, len(attempts))
	assertEqual(t, 1, attempts[0].RequestAttempt)
	assertTrue(t, attempts[0].TotalTime > 0)
	assertTrue(t, attempts[0].TotalTime < 50*time.Millisecond)

	finalTrace := resp.Request.TraceInfo()
	assertEqual(t, 2, finalTrace.RequestAttempt)
	assertTrue(t, finalTrace.TotalTime > 0)
	assertTrue(t, finalTrace.TotalTime < 50*time.Millisecond)
	assertTrue(t, finalTrace.TotalTime == resp.Duration())

	// Ensure attempt 1 trace was not overwritten or mutated by attempt 2
	firstAttemptTrace.lock.RLock()
	defer firstAttemptTrace.lock.RUnlock()
	assertFalse(t, firstAttemptTrace.gotConn.After(firstAttemptTrace.endTime), "attempt 1 gotConn must not be after endTime")
}

func TestTraceInfoMultiRetryWithBackoff(t *testing.T) {
	var count int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&count, 1)
		if att < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("busy"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	retryWaitTime := 50 * time.Millisecond
	var attempts []TraceInfo
	var attemptTraces []*clientTrace

	c := dcnl().
		SetTrace(true).
		SetRetryCount(3).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryWaitTime).
		AddRetryConditions(func(r *Response, err error) bool {
			return r != nil && r.StatusCode() == http.StatusServiceUnavailable
		}).
		AddRetryHooks(func(r *Response, err error) {
			attempts = append(attempts, r.Request.TraceInfo())
			attemptTraces = append(attemptTraces, r.Request.trace)
		})

	start := time.Now()
	resp, err := c.R().Get(ts.URL)
	elapsed := time.Since(start)

	assertNil(t, err)
	assertNotNil(t, resp)
	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, 3, resp.Request.Attempt)
	assertTrue(t, elapsed >= 2*retryWaitTime)

	assertEqual(t, 2, len(attempts))
	for i, att := range attempts {
		assertEqual(t, i+1, att.RequestAttempt)
		assertTrue(t, att.TotalTime > 0)
		assertTrue(t, att.TotalTime < retryWaitTime, "per-attempt TotalTime must not include retry backoff wait")
	}

	finalTrace := resp.Request.TraceInfo()
	assertEqual(t, 3, finalTrace.RequestAttempt)
	assertTrue(t, finalTrace.TotalTime > 0)
	assertTrue(t, finalTrace.TotalTime < retryWaitTime, "final TotalTime must describe final attempt, not retry backoff")
	assertTrue(t, finalTrace.TotalTime == resp.Duration())

	// Verify earlier attempt traces were not corrupted by later attempts
	for i, tr := range attemptTraces {
		tr.lock.RLock()
		if !tr.gotConn.IsZero() && !tr.endTime.IsZero() {
			assertFalse(t, tr.gotConn.After(tr.endTime), fmt.Sprintf("attempt %d gotConn occurred after endTime", i+1))
		}
		tr.lock.RUnlock()
	}
}

func TestTraceInfoRetryHookSetContext(t *testing.T) {
	type attemptKey struct{}
	type callerKey struct{}

	var count int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&count, 1)
		if att == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("busy"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	var callerGotConnCount int32
	callerCtx := context.WithValue(context.Background(), callerKey{}, "keep")
	callerCtx = httptrace.WithClientTrace(callerCtx, &httptrace.ClientTrace{
		GotConn: func(_ httptrace.GotConnInfo) {
			atomic.AddInt32(&callerGotConnCount, 1)
		},
	})

	retryWaitTime := 30 * time.Millisecond
	var firstAttemptTrace *clientTrace
	var firstGotConn time.Time
	var firstEndTime time.Time
	var firstTraceInfo TraceInfo

	c := dcnl().
		SetTrace(true).
		SetRetryCount(2).
		SetRetryWaitTime(retryWaitTime).
		SetRetryMaxWaitTime(retryWaitTime).
		AddRetryConditions(func(r *Response, err error) bool {
			return r != nil && r.StatusCode() == http.StatusServiceUnavailable
		}).
		AddRetryHooks(func(r *Response, err error) {
			firstAttemptTrace = r.Request.trace
			firstAttemptTrace.lock.RLock()
			firstGotConn = firstAttemptTrace.gotConn
			firstEndTime = firstAttemptTrace.endTime
			firstAttemptTrace.lock.RUnlock()
			firstTraceInfo = r.Request.TraceInfo()

			r.Request.SetContext(context.WithValue(r.Request.Context(), attemptKey{}, 2))
		})

	resp, err := c.R().SetContext(callerCtx).Get(ts.URL)
	assertNil(t, err)
	assertNotNil(t, resp)
	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, 2, resp.Request.Attempt)

	// Verify caller context value, retry hook WithValue, and caller-provided trace all reached attempt 2
	assertEqual(t, "keep", resp.Request.RawRequest.Context().Value(callerKey{}))
	assertEqual(t, 2, resp.Request.RawRequest.Context().Value(attemptKey{}))
	assertEqual(t, int32(2), atomic.LoadInt32(&callerGotConnCount))

	// Verify attempt 1 trace was not mutated by attempt 2
	assertNotNil(t, firstAttemptTrace)
	firstAttemptTrace.lock.RLock()
	assertTrue(t, firstAttemptTrace.gotConn.Equal(firstGotConn), "attempt 1 gotConn must not be mutated by attempt 2")
	assertTrue(t, firstAttemptTrace.endTime.Equal(firstEndTime), "attempt 1 endTime must not be mutated by attempt 2")
	assertFalse(t, firstAttemptTrace.gotConn.After(firstAttemptTrace.endTime), "attempt 1 gotConn must not be after endTime")
	firstAttemptTrace.lock.RUnlock()

	assertEqual(t, 1, firstTraceInfo.RequestAttempt)
	assertTrue(t, firstTraceInfo.TotalTime > 0 && firstTraceInfo.TotalTime < retryWaitTime)

	finalTrace := resp.Request.TraceInfo()
	assertEqual(t, 2, finalTrace.RequestAttempt)
	assertTrue(t, finalTrace.TotalTime > 0 && finalTrace.TotalTime < retryWaitTime)
}

func TestTraceInfoTCPConnTimeFallbacks(t *testing.T) {
	base := time.Now()

	// Fallback to dnsStart when dnsDone is zero
	r1 := dcnl().R()
	r1.StartTime = base
	r1.trace = &clientTrace{
		dnsStart:    base.Add(5 * time.Millisecond),
		connectDone: base.Add(20 * time.Millisecond),
	}
	assertEqual(t, 15*time.Millisecond, r1.TraceInfo().TCPConnTime)

	// Fallback to requestStartTime when both dnsDone and dnsStart are zero
	r2 := dcnl().R()
	r2.StartTime = base
	r2.trace = &clientTrace{
		connectDone: base.Add(12 * time.Millisecond),
	}
	assertEqual(t, 12*time.Millisecond, r2.TraceInfo().TCPConnTime)
}

func TestTraceInfoDisableOnSetTraceFalse(t *testing.T) {
	type attemptKey struct{}

	var count int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&count, 1)
		if att == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	var firstAttemptTrace *clientTrace
	var firstGotConn time.Time
	var firstEndTime time.Time

	c := dcnl().
		SetTrace(true).
		SetRetryCount(1).
		SetRetryWaitTime(10 * time.Millisecond).
		SetRetryMaxWaitTime(10 * time.Millisecond).
		AddRetryConditions(func(r *Response, err error) bool {
			return r != nil && r.StatusCode() == http.StatusServiceUnavailable
		}).
		AddRetryHooks(func(r *Response, err error) {
			firstAttemptTrace = r.Request.trace
			firstAttemptTrace.lock.RLock()
			firstGotConn = firstAttemptTrace.gotConn
			firstEndTime = firstAttemptTrace.endTime
			firstAttemptTrace.lock.RUnlock()

			r.Request.SetTrace(false)
			r.Request.SetContext(context.WithValue(r.Request.Context(), attemptKey{}, 2))
		})

	resp, err := c.R().Get(ts.URL)
	assertNil(t, err)
	assertNotNil(t, resp)
	assertEqual(t, http.StatusOK, resp.StatusCode())
	assertEqual(t, 2, resp.Request.RawRequest.Context().Value(attemptKey{}))

	firstAttemptTrace.lock.RLock()
	assertTrue(t, firstAttemptTrace.gotConn.Equal(firstGotConn))
	assertTrue(t, firstAttemptTrace.endTime.Equal(firstEndTime))
	firstAttemptTrace.lock.RUnlock()
}

func TestTraceInfoRetryOnTransportError(t *testing.T) {
	var count int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&count, 1) == 1 {
			// Hijack and close the connection after reading the request to simulate a transport error deterministically
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("webserver doesn't support hijacking")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack failed: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer ts.Close()

	var attempts []TraceInfo
	c := dcnl().
		SetTrace(true).
		SetRetryCount(2).
		SetRetryWaitTime(20 * time.Millisecond).
		SetRetryMaxWaitTime(20 * time.Millisecond).
		AddRetryConditions(func(r *Response, err error) bool {
			return err != nil
		}).
		AddRetryHooks(func(r *Response, err error) {
			attempts = append(attempts, r.Request.TraceInfo())
		})

	resp, err := c.R().Get(ts.URL)
	assertNil(t, err)
	assertNotNil(t, resp)
	assertEqual(t, 2, resp.Request.Attempt)

	assertEqual(t, 1, len(attempts))
	assertEqual(t, 1, attempts[0].RequestAttempt)

	finalTrace := resp.Request.TraceInfo()
	assertEqual(t, 2, finalTrace.RequestAttempt)
	assertTrue(t, finalTrace.TotalTime > 0)
	assertTrue(t, finalTrace.TotalTime == resp.Duration())
}

func TestTraceInfoWithoutEnableTraceOnRetry(t *testing.T) {
	ts := createGetServer(t)
	defer ts.Close()

	c := dcnl().
		SetRetryCount(2).
		SetRetryWaitTime(20 * time.Millisecond).
		SetRetryMaxWaitTime(20 * time.Millisecond).
		AddRetryConditions(func(r *Response, err error) bool {
			return r.StatusCode() == http.StatusTooManyRequests
		})

	resp, err := c.R().Get(ts.URL + "/set-retry-error-recover")
	assertNil(t, err)
	assertNotNil(t, resp)

	tr := resp.Request.TraceInfo()
	assertEqual(t, time.Duration(0), tr.TotalTime)
	assertEqual(t, time.Duration(0), tr.DNSLookup)
	assertEqual(t, time.Duration(0), tr.ConnTime)
	assertEqual(t, time.Duration(0), tr.ServerTime)
	assertEqual(t, time.Duration(0), tr.ResponseTime)
	assertTrue(t, resp.Duration() > 0)
}

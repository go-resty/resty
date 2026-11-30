package resty

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRetryDelayStrategyOverridesRetryAfter(t *testing.T) {
	// A custom strategy must decide the delay for every retry, including a
	// 429 response carrying Retry-After.
	res := &Response{
		RawResponse: &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": []string{"120"}},
		},
	}
	req := &Request{}
	res.Request = req
	req.SetRetryDelayStrategy(RetryConstantDelayStrategy(7 * time.Millisecond))

	b := &backoffWithJitter{min: time.Millisecond, max: time.Second}
	got, err := b.NextWaitDuration(nil, res, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got != 7*time.Millisecond {
		t.Fatalf("delay = %v, want 7ms from the custom strategy (Retry-After was preferred)", got)
	}
}

func TestRetryAfterUsedWithoutCustomStrategy(t *testing.T) {
	res := &Response{
		RawResponse: &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Retry-After": []string{"3"}},
		},
	}
	b := &backoffWithJitter{min: time.Millisecond, max: time.Second}
	got, err := b.NextWaitDuration(nil, res, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got != 3*time.Second {
		t.Fatalf("delay = %v, want 3s from Retry-After", got)
	}
	_ = httptest.NewRecorder // keep import
}

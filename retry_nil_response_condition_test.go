package resty

import (
	"errors"
	"fmt"
	"testing"
)

func TestRetryConditionReceivesNilResponse(t *testing.T) {
	mwErr := errors.New("middleware failed")
	attempts := 0
	conditionCalls := 0

	c := dcnl().
		SetRetryCount(2).
		SetRetryWaitTime(1).
		AddRequestMiddleware(func(*Client, *Request) error {
			attempts++
			return mwErr
		}).
		AddRetryConditions(func(res *Response, _ error) bool {
			conditionCalls++
			if res != nil {
				t.Errorf("expected nil response on middleware error, got %v", res)
			}
			return true
		})

	_, err := c.R().Get("http://example.test")
	if err == nil {
		t.Fatal("expected middleware error")
	}
	fmt.Println("attempts:", attempts, "conditionCalls:", conditionCalls)
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3 (1 initial + 2 retries)", attempts)
	}
	if conditionCalls != 2 {
		t.Errorf("condition calls = %d, want 2", conditionCalls)
	}
}

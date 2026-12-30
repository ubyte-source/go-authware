package oauthwire

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// probeHeader marks the header of the answers of the send tests.
const probeHeader = "X-Probe"

// sendAnswer runs Send against a transport answering status, body, the
// Content-Length length and a probe header.
func sendAnswer(t *testing.T, status int, length int64, body *closeBody) (Answer, error) {
	t.Helper()
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{probeHeader: {"1"}}, Body: body,
			ContentLength: length}, nil
	})}
	return Send(client, NewTokenRequest(t.Context(), tokenURL(), url.Values{}), errTooLarge)
}

// TestSend returns the answer of any status with its header and body, read into room
// made for a declared Content-Length and closed.
func TestSend(t *testing.T) {
	t.Parallel()
	for status, length := range map[int]int64{http.StatusOK: bodySize, http.StatusFound: 0, http.StatusBadGateway: -1} {
		body := &closeBody{Reader: strings.NewReader(testBody)}
		ans, err := sendAnswer(t, status, length, body)
		if err != nil || ans.Status != status || string(ans.Body) != testBody || ans.Header.Get(probeHeader) != "1" ||
			cap(ans.Body) < bytes.MinRead != (length > 0) || body.closes != 1 {
			t.Errorf("Send, length %d = %+v in %d bytes, %v after %d closes, want status %d, the body in room for its "+
				"length and 1 close", length, ans, cap(ans.Body), err, body.closes, status)
		}
	}
}

// TestSendRejects fails an answer past the 1 MiB bound, joining a failed close,
// accepts one at the bound, and returns the failure of the transport.
func TestSendRejects(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	body := &closeBody{Reader: strings.NewReader(strings.Repeat("x", mib+1)), err: errClose}
	ans, err := sendAnswer(t, http.StatusOK, -1, body)
	if ans.Body != nil || ans.Status != 0 || !errors.Is(err, errTooLarge) || !errors.Is(err, errClose) ||
		body.closes != 1 {
		t.Fatalf("Send(1 MiB + 1) = %d bytes, %v after %d closes, want errTooLarge and errClose after 1",
			len(ans.Body), err, body.closes)
	}
	body = &closeBody{Reader: strings.NewReader(strings.Repeat("x", mib))}
	if ans, err = sendAnswer(t, http.StatusOK, -1, body); err != nil || len(ans.Body) != mib {
		t.Fatalf("Send(1 MiB) = %d bytes, %v, want the whole body", len(ans.Body), err)
	}
	refusing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errSend
	})}
	ans, err = Send(refusing, NewTokenRequest(t.Context(), tokenURL(), url.Values{}), errTooLarge)
	if !reflect.DeepEqual(ans, Answer{}) || !errors.Is(err, errSend) {
		t.Fatalf("transport failure: Send = %+v, %v, want the zero Answer and errSend", ans, err)
	}
}

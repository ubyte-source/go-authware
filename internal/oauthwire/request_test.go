package oauthwire

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

func TestNewGetRequest(t *testing.T) {
	t.Parallel()
	u := &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/jwks"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := NewGetRequest(ctx, u)
	if req.Method != http.MethodGet || req.URL.String() != u.String() || req.Context() != ctx ||
		req.Header == nil || len(req.Header) != 0 || req.Body != nil {
		t.Fatalf("NewGetRequest = %s %v %+v, want a bare GET of %v", req.Method, req.URL, req.Header, u)
	}
	req.URL.Path = "/elsewhere"
	if u.Path != "/jwks" {
		t.Fatalf("u path after request rewrite = %q, want /jwks", u.Path)
	}
}

// TestNewPostRequest builds a request whose payload, empty or not, is sent whole and
// with its length each time it is sent.
func TestNewPostRequest(t *testing.T) {
	t.Parallel()
	u := &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/login"}
	odd := oddText[2:] // legal in a header
	for payload, mediaType := range map[string]string{oddText + "/": odd + "=", "": odd + "/"} {
		req := NewPostRequest(t.Context(), u, mediaType, payload)
		want := http.Header{"Content-Type": {mediaType}, "Accept": {"application/json"}}
		if req.Method != http.MethodPost || req.URL.String() != u.String() || req.URL == u ||
			!reflect.DeepEqual(req.Header, want) {
			t.Fatalf("NewPostRequest = %s %v %+v, want a POST to a copy of %v", req.Method, req.URL, req.Header, u)
		}
		checkSent(t, req, payload)
		again, err := req.GetBody()
		if err != nil {
			t.Fatalf("GetBody = %v, want the body again", err)
		}
		req.Body = again
		checkSent(t, req, payload)
	}
}

// checkSent fails t unless a server reads from req, as net/http writes it, payload and
// its length.
func checkSent(t *testing.T, req *http.Request, payload string) {
	t.Helper()
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		t.Fatalf("Write = %v, want nil", err)
	}
	got, err := http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		t.Fatalf("ReadRequest = %v, want the request", err)
	}
	if body, err := io.ReadAll(got.Body); err != nil || string(body) != payload ||
		got.ContentLength != int64(len(payload)) {
		t.Fatalf("server reads %q of length %d, %v, want %q with its length", body, got.ContentLength, err, payload)
	}
}

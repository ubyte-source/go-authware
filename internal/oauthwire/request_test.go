package oauthwire

import (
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

// TestNewPostRequest builds a request whose payload is sent whole each time it is sent.
func TestNewPostRequest(t *testing.T) {
	t.Parallel()
	const payload = `{"name":"api"}`
	u := &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/login"}
	req := NewPostRequest(t.Context(), u, "text/x-login", payload)
	want := http.Header{"Content-Type": {"text/x-login"}, "Accept": {"application/json"}}
	if req.Method != http.MethodPost || req.URL.String() != u.String() || req.URL == u ||
		!reflect.DeepEqual(req.Header, want) || req.ContentLength != int64(len(payload)) {
		t.Fatalf("NewPostRequest = %s %v %+v of %d bytes, want a POST of the payload to a copy of %v", req.Method,
			req.URL, req.Header, req.ContentLength, u)
	}
	again, err := req.GetBody()
	if err != nil {
		t.Fatalf("GetBody = %v, want the body again", err)
	}
	for _, body := range []io.ReadCloser{req.Body, again} {
		if sent, err := io.ReadAll(body); err != nil || string(sent) != payload {
			t.Fatalf("body = %q, %v, want %q", sent, err, payload)
		}
	}
}

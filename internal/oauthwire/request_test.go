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

func TestNewPostRequest(t *testing.T) {
	t.Parallel()
	u := &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/login"}
	odd := oddText[2:] // legal in a header
	for _, mediaType := range []string{odd + "=", odd + "/"} {
		req := NewPostRequest(t.Context(), u, mediaType, "")
		want := http.Header{"Content-Type": {mediaType}, "Accept": {"application/json"}}
		if req.Method != http.MethodPost || req.URL.String() != u.String() || req.URL == u ||
			!reflect.DeepEqual(req.Header, want) {
			t.Fatalf("NewPostRequest = %s %v %+v, want a POST to a copy of %v", req.Method, req.URL, req.Header, u)
		}
	}
}

// TestNewPostRequestBody sends a payload, empty or not, whole and with its length each
// time the request is sent.
func TestNewPostRequestBody(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{oddText + "/", ""} {
		req := NewPostRequest(t.Context(), &url.URL{}, "", payload)
		again, err := req.GetBody()
		if err != nil {
			t.Fatalf("GetBody = %v, want the body again", err)
		}
		sent, err := io.ReadAll(io.MultiReader(req.Body, again))
		if err != nil || string(sent) != payload+payload || req.ContentLength != int64(len(payload)) ||
			(req.Body == http.NoBody) != (payload == "") {
			t.Fatalf("body and its copy = %q of length %d, %v, want %q each", sent, req.ContentLength, err, payload)
		}
	}
}

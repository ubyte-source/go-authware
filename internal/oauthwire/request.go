package oauthwire

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// NewGetRequest builds a GET of a copy of u, which its caller checked.
func NewGetRequest(ctx context.Context, u *url.URL) *http.Request {
	return newRequest(ctx, http.MethodGet, u, nil)
}

// NewPostRequest builds a replayable POST of payload, a document of the media type
// contentType, to a copy of u, which passed the outbound URL policy; it accepts JSON.
func NewPostRequest(ctx context.Context, u *url.URL, contentType, payload string) *http.Request {
	req := newRequest(ctx, http.MethodPost, u, strings.NewReader(payload))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", JSONContentType)
	return req
}

// newRequest builds a request of body to a copy of u, which it does not parse again.
func newRequest(ctx context.Context, method string, u *url.URL, body io.Reader) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, method, "", body) //nolint:errcheck // a nil ctx or a bad method fails
	target := *u
	req.URL = &target
	return req
}

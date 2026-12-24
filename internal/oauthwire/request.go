package oauthwire

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// NewGetRequest builds a GET of a copy of u, which passed the outbound URL
// policy.
func NewGetRequest(ctx context.Context, u *url.URL) *http.Request {
	return newRequest(ctx, http.MethodGet, u)
}

// NewPostRequest builds a replayable POST of payload, a document of the media type
// contentType, to a copy of u, which passed the outbound URL policy; it accepts JSON.
func NewPostRequest(ctx context.Context, u *url.URL, contentType, payload string) *http.Request {
	req := newRequest(ctx, http.MethodPost, u)
	req.Body = io.NopCloser(strings.NewReader(payload))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(payload)), nil
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", JSONContentType)
	return req
}

// newRequest builds a bodiless request to a copy of u by hand, as
// http.NewRequestWithContext would parse u again.
func newRequest(ctx context.Context, method string, u *url.URL) *http.Request {
	target := *u
	return (&http.Request{Method: method, URL: &target, Header: http.Header{}}).WithContext(ctx)
}

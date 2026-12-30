package authware

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
)

// TestGetDocument asks for JSON, returns a document within its limit, even an empty
// one, and refuses a longer one, a redirect to a document and a URL the policy refuses.
func TestGetDocument(t *testing.T) {
	const document, pathEmpty, pathMoved = "0123456789", "/empty", "/moved"
	client := netguard.Client(&http.Client{Transport: hostTransport{testIssuerHost: http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q, want application/json", got)
		}
		switch r.URL.Path {
		case testJWKSPath:
			writeBody(t, w, document)
		case pathEmpty:
			w.WriteHeader(http.StatusNoContent)
		case pathMoved:
			http.Redirect(w, r, testJWKSPath, http.StatusFound)
		}
	})}}, time.Second)
	for _, tc := range []struct {
		url   string
		limit int64
		want  error
		body  string
	}{
		{testJWKSURL, int64(len(document)), nil, document},
		{testJWKSURL, int64(len(document)) - 1, errBodyTooLarge, ""},
		{"https://" + testIssuerHost + pathEmpty, int64(len(document)), nil, ""},
		{"https://" + testIssuerHost + pathMoved, int64(len(document)), statusError(http.StatusFound), ""},
		{"http://example.com/x", int64(len(document)), ErrInsecureURL, ""},
	} {
		body, err := getDocument(t.Context(), client, tc.url, tc.limit)
		if !errorMatches(err, tc.want) || body != tc.body {
			t.Errorf("getDocument(%s, %d) = %q, %v; want %q, %v", tc.url, tc.limit, body, err, tc.body, tc.want)
		}
	}
}

func TestRefusedAnswer(t *testing.T) {
	for _, tc := range []struct {
		code, want string
	}{
		{"", "answer refused: status 404"},
		{"invalid_request", `answer refused: status 404 error "invalid_request"`},
	} {
		err := refusedAnswer(http.StatusNotFound, tc.code, "the peer's text")
		if !errors.Is(err, errRefusedAnswer) || err.Error() != tc.want {
			t.Errorf("refusedAnswer(404, %q) = %v, want %q", tc.code, err, tc.want)
		}
	}
}

package oauthwire

import (
	"errors"
	"io"
	"net/http"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
)

// maxErrorBody bounds in bytes what FetchAnswer reads of an answer that is not 2xx.
const maxErrorBody = 4 << 10

// Fetch is FetchAnswer for a caller that reads the body alone.
func Fetch(client *http.Client, req *http.Request, limit int64, tooLarge error,
	refused func(status int, code, description string) error,
) (string, error) {
	ans, err := FetchAnswer(client, req, limit, tooLarge, refused)
	return string(ans.Body), err
}

// FetchAnswer sends req and returns a 2xx answer, failing with tooLarge past limit
// bytes; another status fails with the error, never nil, that refused makes of it and
// the OAuth error in its first 4 KiB; a failed send, read or close fails it too.
func FetchAnswer(client *http.Client, req *http.Request, limit int64, tooLarge error,
	refused func(status int, code, description string) error,
) (Answer, error) {
	query := req.URL.RawQuery
	return netguard.Exchange(client, req, func(resp *http.Response) (Answer, error) {
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			head, err := readHead(resp.Body)
			code, description := errorMembers(head, withSent(query, resp.Request))
			return Answer{}, errors.Join(refused(resp.StatusCode, code, description), err)
		}
		return readAnswer(resp, limit, tooLarge)
	})
}

// withSent returns query, that of a URL, and the one its transport sent with it in the
// request r, where r tells: a client can add a key to each request.
func withSent(query string, r *http.Request) string {
	if r == nil || r.URL == nil || r.URL.RawQuery == query {
		return query
	}
	return query + "&" + r.URL.RawQuery
}

// readAnswer returns resp with its body read within limit bytes, failing with tooLarge
// past them; the body stays open.
func readAnswer(resp *http.Response, limit int64, tooLarge error) (Answer, error) {
	body, err := netguard.ReadSized(resp.Body, resp.ContentLength, limit, tooLarge)
	if err != nil {
		return Answer{}, err
	}
	return Answer{Header: resp.Header, Body: body, Status: resp.StatusCode}, nil
}

// readHead returns the first maxErrorBody bytes of r, or those before a failed
// read, which it wraps.
func readHead(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxErrorBody))
	if err != nil {
		return data, netguard.ReadFailure(err)
	}
	return data, nil
}

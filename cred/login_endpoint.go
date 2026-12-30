package cred

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
)

// loginEndpoint is a validated login and the headers its answer yields.
type loginEndpoint struct {
	client   *http.Client
	url      *url.URL
	headers  []configHeader
	body     loginBody
	echo     string
	session  []sessionHeader
	lifetime time.Duration
}

// ending tells how a login ended: what its own server answered, whatever else failed.
type ending uint8

const (
	// loginOutage is no answer, a 2xx one that breaks off, or one with 5xx.
	loginOutage ending = iota
	// loginOpened is an answer that carries the session.
	loginOpened
	// loginRefused is the server's no to the tenant or the account: an answer with any
	// other status, or a 2xx one without the session.
	loginRefused
	// loginThrottled is an answer with 429, which a server gives both to too many requests
	// and to an account it has locked.
	loginThrottled
)

// endingOf returns how a login answered with status, not 2xx, ended.
func endingOf(status int) ending {
	switch {
	case status == http.StatusTooManyRequests:
		return loginThrottled
	case status >= http.StatusInternalServerError && status < serverErrorEnd:
		return loginOutage
	}
	return loginRefused
}

// login opens a session of tenant, none when it is empty, and returns the token whose
// headers carry it and how the login ended. The error of a refused one holds no text of
// the answer, which may repeat the credentials sent.
func (e *loginEndpoint) login(ctx context.Context, tenant string) (tok *Token, end ending, err error) {
	req := oauthwire.NewPostRequest(ctx, e.url, oauthwire.JSONContentType, e.body.text(tenant))
	for _, h := range e.headers {
		req.Header.Set(h.name, h.text.Reveal())
	}
	req.Host = req.Header.Get(hostHeader)
	// This login alone wraps oversized, so no failure of its client passes for it.
	oversized := fmt.Errorf("%w: the login's answer is over 1 MiB", ErrInvalidTokenResponse)
	got, err := oauthwire.FetchAnswer(e.client, req, oauthwire.MaxTokenBody, oversized,
		func(status int, _, _ string) error {
			end = endingOf(status)
			return newOAuth2Error(status, "", "")
		})
	if errors.Is(err, oversized) {
		end = loginRefused
	}
	if err != nil {
		return nil, end, err
	}
	answer := loginAnswer(got)
	if tok, err = e.token(&answer, tenant); err != nil {
		return nil, loginRefused, err
	}
	return tok, loginOpened, nil
}

// token returns the token of the session of tenant that a opens, good for the lifetime
// of a session from now, or an error wrapping ErrInvalidTokenResponse.
func (e *loginEndpoint) token(a *loginAnswer, tenant string) (*Token, error) {
	if err := a.confirm(e.echo, tenant); err != nil {
		return nil, err
	}
	tok, err := headersToken(e.session, a)
	if err != nil {
		return nil, err
	}
	if e.lifetime > 0 {
		tok.Expires = time.Now().Add(e.lifetime)
	}
	return tok, nil
}

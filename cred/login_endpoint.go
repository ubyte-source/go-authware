package cred

import (
	"context"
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

// login opens a session of tenant, none when it is empty, and returns the token whose
// headers carry it.
func (e *loginEndpoint) login(ctx context.Context, tenant string) (*Token, error) {
	req := oauthwire.NewPostRequest(ctx, e.url, oauthwire.JSONContentType, e.body.text(tenant))
	for _, h := range e.headers {
		req.Header.Set(h.name, h.text.Reveal())
	}
	req.Host = req.Header.Get(hostHeader)
	got, err := oauthwire.FetchAnswer(e.client, req, oauthwire.MaxTokenBody, ErrInvalidTokenResponse, newLoginError)
	if err != nil {
		return nil, err
	}
	answer := loginAnswer(got)
	return e.token(&answer, tenant)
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

// newLoginError returns the *OAuth2Error of a refused login without the text of the
// answer, which may repeat the credentials sent.
func newLoginError(status int, _, _ string) error {
	return newOAuth2Error(status, "", "")
}

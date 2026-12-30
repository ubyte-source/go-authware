package cred

import (
	"cmp"
	"log/slog"
	"net/http"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// LoginConfig configures NewLogin.
type LoginConfig struct {
	// HTTPClient is the base client; a copy that refuses redirects and keeps no
	// cookie is used.
	HTTPClient *http.Client
	// ErrorLog receives, at warn level, every failed login with its tenant; nil, the
	// default, logs nothing. The context of a record names the tenant of its request, so
	// a handler that signs with this login names its own.
	ErrorLog *slog.Logger
	// URL is the login endpoint, which receives a POST.
	URL string
	// Headers holds the headers of the login, a Host among them replacing that of URL;
	// its Content-Type is application/json unless they name another.
	Headers map[string]secret.Value
	// Body holds the body of the login: JSON, a form when Headers name that type, or any
	// text of another type, which takes a credential or a tenant only when it is JSON.
	Body secret.Value
	// Username is what {username} stands for in Headers and in Body, which writes it as
	// JSON or a form asks; {basic} stands for it and Password as HTTP Basic sends them.
	Username string
	// Password is what {password} stands for there, written the same way.
	Password secret.Value
	// SessionHeaders holds the headers of a signed request. In their values {cookies}
	// stands for every live cookie net/http reads in the answer, {cookie:NAME} and
	// {header:NAME} for one of them and of its headers, {json:A.B} for a string member.
	SessionHeaders map[string]secret.Value
	// TenantMember is the member that a login to the tenant of WithTenant adds to the
	// JSON object Body, written as in {json:A.B}, or the parameter that it adds to a form;
	// empty refuses every tenant.
	TenantMember string
	// TenantEcho is the member, written the same way, in which the answer must name
	// that tenant again, in any letter case; empty checks nothing.
	TenantEcho string
	// Timeout bounds each login, and the wait for the logins before it; zero means 10s.
	Timeout time.Duration
	// Lifetime bounds the use of a session whose end the server does not tell with a
	// 401; zero uses each until a 401.
	Lifetime time.Duration
}

// Validate reports every problem NewLogin refuses c for, joined; each wraps
// ErrInvalidConfig, and an insecure URL also wraps ErrInsecureTokenURL.
func (c *LoginConfig) Validate() error {
	if c == nil {
		return errNilConfig
	}
	_, err := c.endpoint()
	return err
}

// endpoint returns the login endpoint of c, reached through a copy of its HTTPClient,
// or the problems Validate reports.
func (c *LoginConfig) endpoint() (*loginEndpoint, error) {
	p := problems.New(ErrInvalidConfig)
	u, err := netguard.Check(c.URL, ErrInsecureTokenURL)
	p.Add(err)
	headers := loginHeaders(p, c.Headers, c.references(func(text string) string { return text }))
	session := sessionHeaders(p, c.SessionHeaders)
	c.checkCredentials(p)
	body := c.body(p, mediaType(headers))
	c.checkEcho(p)
	p.NonNegative("timeout", c.Timeout)
	p.NonNegative("lifetime", c.Lifetime)
	if err := p.Err(); err != nil {
		return nil, err
	}
	client := netguard.Client(c.HTTPClient, cmp.Or(c.Timeout, defaultTimeout))
	client.Jar = nil
	return &loginEndpoint{
		client:   client,
		url:      u,
		headers:  headers,
		body:     body,
		echo:     c.TenantEcho,
		session:  session,
		lifetime: c.Lifetime,
	}, nil
}

// checkEcho records in p why no answer can name the tenant of its login again.
func (c *LoginConfig) checkEcho(p *problems.List) {
	if c.TenantEcho == "" {
		return
	}
	if c.TenantMember == "" {
		p.Addf("tenant echo without a tenant member")
	}
	if !isMemberPath(c.TenantEcho) {
		p.Addf(notMemberPath, "tenant echo", c.TenantEcho)
	}
}

// NewLogin returns a Signer that signs with the session a login opens, or an error
// wrapping ErrInvalidConfig. It keeps one session for each tenant of WithTenant, opened
// at the first request that names it, and NewTransport opens another after a 401.
func NewLogin(cfg *LoginConfig) (Signer, error) {
	if cfg == nil {
		return nil, errNilConfig
	}
	e, err := cfg.endpoint()
	if err != nil {
		return nil, err
	}
	log := cmp.Or(cfg.ErrorLog, slog.New(slog.DiscardHandler))
	return AsSigner(&sessions{
		account: newAccount(e, log, cmp.Or(cfg.Timeout, defaultTimeout)),
		seats:   make(map[string]*seat),
	}), nil
}

package cred

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

func TestLoginConfigValidate(t *testing.T) {
	if err := (*LoginConfig)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	valid := loginConfig(nil)
	valid.Headers, valid.TenantEcho = secrets(map[string]string{"X-Call-Type": "2"}), "data.site"
	valid.Body, valid.TenantMember = secret.New(`{"params":{"user":"u"}}`), "params.db"
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	for _, tc := range []struct {
		name string
		edit func(c *LoginConfig)
		want string
	}{
		{"no URL", func(c *LoginConfig) { c.URL = "" }, "insecure token URL: missing host"},
		{"userinfo", func(c *LoginConfig) { c.URL = "https://u:p@api.example" },
			"insecure token URL: userinfo not allowed"},
		{"login header net/http sets", func(c *LoginConfig) {
			c.Headers = secrets(map[string]string{"content-length": "1"})
		}, `login header "Content-Length" is not a header name a request can set`},
		{"login headers", func(c *LoginConfig) {
			c.Headers = secrets(map[string]string{"X-K": "\n", "x-k": "", "z k": "v"})
		}, `login header "X-K" is set twice` + newline +
			`cred: invalid config: login header "z k" is not a header name a request can set` + newline +
			`cred: invalid config: login header "X-K" is empty or not a valid header value` + newline +
			`cred: invalid config: login header "X-K" is empty or not a valid header value`},
		{"login host", func(c *LoginConfig) { c.Headers = secrets(map[string]string{"host": "https://api.example"}) },
			`login header "Host" is empty or not a valid header value`},
		{"body of no type", func(c *LoginConfig) {
			c.Headers = secrets(map[string]string{"accept": "text/plain"})
			c.Body, c.TenantMember, c.TenantEcho = secret.New("user=u"), "", ""
		}, "login body is not JSON, and no login header names another type"},
		{"body of a type no header can carry", func(c *LoginConfig) {
			c.Headers, c.Username = secrets(map[string]string{"content-type": "{username}"}), "application/json "
			c.Body, c.TenantMember, c.TenantEcho = secret.New("user=u"), "", ""
		}, `login header "Content-Type" is empty or not a valid header value` + newline +
			"cred: invalid config: login body is not JSON, and no login header names another type"},
		{"no session", func(c *LoginConfig) { c.SessionHeaders = nil },
			"no session header refers to the login's answer"},
		{"member path", func(c *LoginConfig) { c.TenantMember = "params." },
			`tenant member "params." is not member names joined by dots`},
		{"braces", func(c *LoginConfig) { c.TenantMember, c.TenantEcho = "json:site}", "{site" },
			`tenant member "json:site}" is not member names joined by dots` + newline +
				`cred: invalid config: tenant echo "{site" is not member names joined by dots`},
		{"echo alone", func(c *LoginConfig) { c.TenantMember, c.TenantEcho = "", "site" },
			"tenant echo without a tenant member"},
		{"echo path alone", func(c *LoginConfig) { c.TenantMember, c.TenantEcho = "", "." },
			"tenant echo without a tenant member" + newline +
				`cred: invalid config: tenant echo "." is not member names joined by dots`},
		{"echo path", func(c *LoginConfig) { c.TenantEcho = "data..site" },
			`tenant echo "data..site" is not member names joined by dots`},
		{"negative timeout", func(c *LoginConfig) { c.Timeout = -time.Nanosecond }, "timeout is negative"},
		{"negative lifetime", func(c *LoginConfig) { c.Lifetime = -time.Nanosecond }, "lifetime is negative"},
	} {
		c := loginConfig(nil)
		tc.edit(c)
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) || err.Error() != "cred: invalid config: "+tc.want {
			t.Errorf("%s: Validate() = %v, want only %q", tc.name, err, tc.want)
		}
	}
}

// TestLoginConfigValidateJoined reports every problem at once, without the body or the
// value of a header, and matches an insecure URL.
func TestLoginConfigValidateJoined(t *testing.T) {
	c := &LoginConfig{
		URL: "http://169.254.169.254", Headers: secrets(map[string]string{"X-Key": "s3cr3t\n"}),
		Body: secret.New("s3cr3t"), Username: "s3cr3t", Password: secret.New("s3cr3t\n"),
		SessionHeaders: secrets(map[string]string{"X-Key": "{s3cr3t}"}), TenantMember: "site", TenantEcho: ".",
		Timeout: -time.Second, Lifetime: -time.Second,
	}
	const problems = 12
	err := c.Validate()
	if !errors.Is(err, ErrInsecureTokenURL) || !eachInvalid(err) || strings.Count(err.Error(), newline) != problems-1 ||
		strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("Validate() = %v, want %d joined problems without a secret", err, problems)
	}
}

// TestLoginConfigEndpoint reaches the login through a copy of the base client that
// refuses redirects and keeps no cookie.
func TestLoginConfigEndpoint(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New = %v, want a jar", err)
	}
	base := &http.Client{Timeout: time.Minute, Jar: jar}
	for timeout, want := range map[time.Duration]time.Duration{0: wantTimeout, customTimeout: customTimeout} {
		for _, given := range []*http.Client{nil, base} {
			cfg := loginConfig(nil)
			cfg.HTTPClient, cfg.Timeout = given, timeout
			client := mustLogin(t, cfg).client
			if client.Timeout != want || !guarded(client) || client.Jar != nil || base.Jar != jar || guarded(base) {
				t.Fatalf("endpoint(Timeout %v) logs in through %+v, a copy of %+v; want one without a jar that"+
					" refuses redirects, within %v", timeout, client, given, want)
			}
		}
	}
}

func TestNewLogin(t *testing.T) {
	for name, cfg := range map[string]*LoginConfig{"nil": nil, "empty": {}} {
		if s, err := NewLogin(cfg); s != nil || !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NewLogin(%s) = %v, %v, want ErrInvalidConfig", name, s, err)
		}
	}
	if a := mustSessions(t, loginConfig(nil)).account; a.log.Enabled(t.Context(), slog.LevelError) {
		t.Errorf("log of a login without ErrorLog = %v, want one that discards", a.log.Handler())
	}
}

// TestNewLoginTenants keeps one session for each tenant, however near their names, and
// tells whether a refused tenant is refused alone by a login to the last that opened.
func TestNewLoginTenants(t *testing.T) {
	srv := &loginServer{}
	s := loginSigner(t, loginConfig(srv))
	tenants := append(near(testTenant), testTenant, testTenant+"\x01", "")
	for range 2 {
		for i, name := range tenants {
			want := "sid=" + url.QueryEscape(name) + "-" + strconv.Itoa(i+1)
			if got, err := sessionOf(t, s, name); err != nil || got != want {
				t.Fatalf("session of %q = %q, %v, want %q", name, got, err, want)
			}
		}
	}
	if got := len(srv.asked); got != len(tenants) {
		t.Fatalf("logins = %d, want one for each of %d tenants", got, len(tenants))
	}
	srv.status = failingOnly(http.StatusUnauthorized, "typo", "wrong")
	for refused, last := range map[string]string{"typo": " " + testTenant + "\x01/", "wrong": testTenant + "\x01="} {
		if _, err := sessionOf(t, s, last); err != nil {
			t.Fatalf("session of %q = %v, want nil", last, err)
		}
		_, err := sessionOf(t, s, refused)
		if checked := srv.asked[len(srv.asked)-1]; !errors.Is(err, ErrInvalidTenant) || checked != last {
			t.Errorf("session of %s = %v after a login to %q, want it refused alone after one to %q", refused, err,
				checked, last)
		}
	}
}

// openingOnce opens the first session and answers every login after it with status.
func openingOnce(status int) func(tenant string) int {
	opened := false
	return func(string) int {
		if opened {
			return status
		}
		opened = true
		return http.StatusOK
	}
}

// TestNewLoginErrorLog logs, at warn level with its tenant and its own failure, each
// login that failed, the one that checks the credentials after another included, and
// neither one that opens nor the requests and the tenants that wait after a failure.
func TestNewLoginErrorLog(t *testing.T) {
	const failed = `level=WARN msg="cred: login failed" `
	refusing := func(tenant string) int {
		if tenant == "" {
			return http.StatusBadGateway
		}
		return http.StatusForbidden
	}
	for name, tc := range map[string]struct {
		status  func(tenant string) int
		refused int
		want    []string
	}{
		"open": {answering(http.StatusOK), 0, nil},
		"outage": {answering(http.StatusBadGateway), http.StatusBadGateway,
			[]string{failed + `tenant=alpha error="oauth2: status 502"`,
				failed + `tenant=beta error="oauth2: status 502"`, failed + `tenant=gamma error="oauth2: status 502"`}},
		"refused": {refusing, http.StatusForbidden,
			[]string{failed + `tenant=alpha error="oauth2: status 403"`,
				failed + `tenant="" error="oauth2: status 502"`, failed + `tenant=beta error="oauth2: status 403"`,
				failed + `tenant=gamma error="oauth2: status 403"`}},
		"refused after one": {openingOnce(http.StatusForbidden), 0,
			[]string{failed + `tenant=beta error="oauth2: status 403"`,
				failed + `tenant=alpha error="oauth2: status 403"`}},
		"refused alone": {failingOnly(http.StatusUnauthorized, "alpha"), http.StatusUnauthorized, []string{failed +
			`tenant=alpha error="cred: invalid tenant: the server refuses it alone: oauth2: status 401"`}},
	} {
		synctest.Test(t, func(t *testing.T) {
			var logs bytes.Buffer
			cfg := loginConfig(&loginServer{status: tc.status})
			cfg.ErrorLog = slog.New(slog.NewTextHandler(&logs, nil))
			s := loginSigner(t, cfg)
			for _, tenant := range []string{"alpha", "alpha", "beta", "gamma"} {
				if _, err := sessionOf(t, s, tenant); tenant == "alpha" && statusOf(err) != tc.refused {
					t.Fatalf("%s: session of alpha = %v, want the status %d", name, err, tc.refused)
				}
				synctest.Wait()
			}
			var got []string
			for line := range strings.Lines(logs.String()) {
				_, record, _ := strings.Cut(strings.TrimSpace(line), " ")
				got = append(got, record)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%s: log = %q, want %q", name, got, tc.want)
			}
		})
	}
}

// TestNewLoginRenews opens another session when a request is answered with 401, for the
// tenant of that request alone, and sends the request again with its body.
func TestNewLoginRenews(t *testing.T) {
	srv := &loginServer{}
	ended := map[string]bool{"sid=alpha-1": true}
	var sent []string
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/login" {
			return srv.RoundTrip(r)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, fmt.Errorf("request body: %w", err)
		}
		session, status := r.Header.Get("Cookie"), http.StatusOK
		if ended[session] {
			status = http.StatusUnauthorized
		}
		sent = append(sent, session+" "+string(body))
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	client := &http.Client{Transport: NewTransport(base, loginSigner(t, loginConfig(srv)))}
	for _, tenant := range []string{"alpha", "beta", "alpha"} {
		ctx, err := WithTenant(t.Context(), tenant)
		if err != nil {
			t.Fatalf("WithTenant(%s) = %v, want a context", tenant, err)
		}
		r := newReq(t, http.MethodPost, testAPIURL, strings.NewReader("body")).WithContext(ctx)
		resp, err := client.Do(r)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("POST as %s = %v, %v, want 200", tenant, resp, err)
		}
		closeResponse(t, resp)
	}
	const want = "sid=alpha-1 body|sid=alpha-2 body|sid=beta-3 body|sid=alpha-2 body"
	if got := strings.Join(sent, "|"); got != want {
		t.Fatalf("requests = %s, want %s", got, want)
	}
}

// ExampleNewLogin calls an appliance for one of its sites, after the login that opens a
// session of it.
func ExampleNewLogin() {
	appliance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/login" {
			fmt.Println(r.Header.Get("Cookie"), r.Header.Get("X-Csrf-Token"))
			return
		}
		login, err := io.ReadAll(r.Body)
		fmt.Println(string(login), err)
		w.Header().Set("Set-Cookie", "sid=s1; HttpOnly")
		if _, err := io.WriteString(w, `{"data":{"site":"Alpha","csrf":"c1"}}`); err != nil {
			log.Print(err)
		}
	}))
	signer, err := NewLogin(&LoginConfig{
		URL:      appliance.URL + "/api/login",
		Body:     secret.New(`{"user":"{username}","password":"{password}"}`),
		Username: "inventory",
		Password: secret.New(`p4"ss`),
		SessionHeaders: map[string]secret.Value{
			"Cookie":       secret.New("sid={cookie:sid}"),
			"X-Csrf-Token": secret.New("{json:data.csrf}"),
		},
		TenantMember: "site",
		TenantEcho:   "data.site",
	})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: NewTransport(nil, signer)}
	ctx, err := WithTenant(context.Background(), "alpha")
	if err != nil {
		log.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, appliance.URL+"/api/devices", http.NoBody)
	if err != nil {
		log.Fatal(err)
	}
	defer appliance.Close()
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := resp.Body.Close(); err != nil {
		fmt.Println(err)
	}
	// Output:
	// {"user":"inventory","password":"p4\"ss","site":"alpha"} <nil>
	// sid=s1 c1
}

// BenchmarkNewLogin signs with the open session of a tenant.
func BenchmarkNewLogin(b *testing.B) {
	signer, err := NewLogin(loginConfig(&loginServer{}))
	if err != nil {
		b.Fatalf("NewLogin = %v, want a signer", err)
	}
	ctx, err := WithTenant(b.Context(), "alpha")
	if err != nil {
		b.Fatalf("WithTenant = %v, want a context", err)
	}
	r := newReq(b, http.MethodGet, testAPIURL, http.NoBody).WithContext(ctx)
	if err := signer.Sign(ctx, r); err != nil || r.Header.Get("Cookie") != "sid=alpha-1" {
		b.Fatalf("Sign = %v with %q, want nil and sid=alpha-1", err, r.Header.Get("Cookie"))
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		own := r.Clone(ctx)
		for pb.Next() {
			if err := signer.Sign(ctx, own); err != nil {
				b.Errorf("Sign = %v, want nil", err)
				return
			}
		}
	})
}

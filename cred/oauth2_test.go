package cred

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

func clientCredentialsFor(t *testing.T, tokenURL string, mutate func(*ClientCredentialsConfig)) TokenSource {
	t.Helper()
	cfg := &ClientCredentialsConfig{ClientConfig: ClientConfig{
		TokenURL: tokenURL, ClientID: testClientID, ClientSecret: secret.New("s"),
	}}
	if mutate != nil {
		mutate(cfg)
	}
	src, err := NewClientCredentials(cfg)
	if err != nil {
		t.Fatalf("NewClientCredentials = %v, want a source", err)
	}
	return src
}

func TestNewClientCredentials(t *testing.T) {
	if _, err := NewClientCredentials(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewClientCredentials(nil) = %v, want ErrInvalidConfig", err)
	}
	want := "cred: invalid config: " + strings.Join([]string{
		"insecure token URL: userinfo not allowed", "missing client ID", "unknown auth style 7",
		`scope "read write" is not a scope token`, "timeout is negative",
	}, newline+"cred: invalid config: ")
	withUser := strings.Replace(idpEndpoint, "//", "//user@", 1)
	_, err := NewClientCredentials(&ClientCredentialsConfig{ClientConfig: ClientConfig{
		TokenURL: withUser, AuthStyle: 7, Scopes: []string{"read write"}, Timeout: -time.Second,
	}})
	if !errors.Is(err, ErrInsecureTokenURL) || !errors.Is(err, ErrInvalidConfig) || err.Error() != want {
		t.Fatalf("NewClientCredentials = %v, want every problem: %s", err, want)
	}
}

func TestClientCredentialsConfigValidate(t *testing.T) {
	if err := (*ClientCredentialsConfig)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	cfg := &ClientCredentialsConfig{ClientConfig: ClientConfig{
		TokenURL: idpEndpoint, ClientID: testClientID, Scopes: []string{"read"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}
	cfg.Scopes = []string{"read write"}
	if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), `"read write"`) {
		t.Fatalf("spaced scope Validate() = %v, want ErrInvalidConfig naming the scope", err)
	}
}

func TestClientCredentialsToken(t *testing.T) {
	rec := newRecording(t, answer(http.StatusOK, okToken))
	src := clientCredentialsFor(t, rec.srv.URL, func(c *ClientCredentialsConfig) {
		c.Scopes, c.Audience = []string{"Api://X/.default", "https://mail.google.com/"}, oddText+"/"
	})
	before := time.Now()
	tok := nextToken(t, src)
	after := time.Now()
	if tok.Value.Reveal() != wantAccess || tok.Type != "Bearer" {
		t.Fatalf("token = %q %q, want Bearer %s", tok.Type, tok.Value.Reveal(), wantAccess)
	}
	if tok.Expires.Before(before.Add(time.Hour)) || tok.Expires.After(after.Add(time.Hour)) {
		t.Fatalf("Expires = %v, want an hour after a time in [%v, %v]", tok.Expires, before, after)
	}
	nextToken(t, clientCredentialsFor(t, rec.srv.URL, func(c *ClientCredentialsConfig) {
		c.AuthStyle, c.Audience = AuthStyleParams, oddText+"="
	}))
	nextToken(t, clientCredentialsFor(t, rec.srv.URL, nil))
	grant := []string{"client_credentials"}
	for i, want := range []url.Values{
		{"grant_type": grant, "audience": {oddText + "/"}, "scope": {"Api://X/.default https://mail.google.com/"}},
		{"grant_type": grant, "audience": {oddText + "="}, "client_id": {testClientID}, "client_secret": {"s"}},
		{"grant_type": grant},
	} {
		if got := rec.requests()[i].form; !reflect.DeepEqual(got, want) {
			t.Errorf("form %d = %v, want %v", i, got, want)
		}
	}
}

// TestClientCredentialsTokenPassesTheContext posts the grant under the context
// Token gets, for several goroutines at once.
func TestClientCredentialsTokenPassesTheContext(t *testing.T) {
	transport := &markedTransport{}
	src, err := NewClientCredentials(&ClientCredentialsConfig{ClientConfig: ClientConfig{
		HTTPClient: &http.Client{Transport: transport}, TokenURL: idpEndpoint, ClientID: testClientID,
	}})
	if err != nil {
		t.Fatalf("NewClientCredentials = %v, want a source", err)
	}
	atOnce(func() {
		if _, err := src.Token(markedContext(t)); err != nil {
			t.Errorf("Token = %v, want nil", err)
		}
	})
	if n := transport.marked.Load(); n != racers {
		t.Fatalf("marked requests = %d, want one for each of %d callers", n, racers)
	}
}

func TestClientCredentialsTokenErrors(t *testing.T) {
	who := strings.Repeat("Who? ", 20) + "Nobody/"
	for body, want := range map[string]OAuth2Error{
		`{"error":"invalid_client","error_description":"` + who + `"}`: {http.StatusUnauthorized, "invalid_client",
			who},
		`{"error":"temporarily_unavailable"}`:           {http.StatusServiceUnavailable, "temporarily_unavailable", ""},
		`{"error":"Denied=","error_description":"no="}`: {http.StatusForbidden, "Denied=", "no="},
	} {
		rec := newRecording(t, answer(want.Status, body))
		_, err := clientCredentialsFor(t, rec.srv.URL, nil).Token(t.Context())
		var oe *OAuth2Error
		if !errors.As(err, &oe) || *oe != want || oe.Transient() != (want.Status == http.StatusServiceUnavailable) ||
			!strings.HasPrefix(err.Error(), "cred: client credentials: ") {
			t.Errorf("%s: Token = %v, want the *OAuth2Error of the answer, transient only after a 503, named after "+
				"the grant", body, err)
		}
	}
	const refused = "cred: client credentials: invalid token response"
	for body, want := range map[string]string{
		`{"token_type":"Bearer"}`:    refused + ": missing access_token",
		`{"access_token":" s3cr3t"}`: refused + ": token value is empty or not a valid header value",
		`{"access_token":"s3cr3t","token_type":"` + spacedScheme + `"}`: refused + `: token type "` + spacedScheme +
			`" is not a valid scheme`,
		`{"access_token":"s3cr3t","expires_in":-1}`: refused + ": expires_in is not a positive number",
		okToken + "{}": refused,
	} {
		rec := newRecording(t, answer(http.StatusOK, body))
		_, err := clientCredentialsFor(t, rec.srv.URL, nil).Token(t.Context())
		if !errors.Is(err, ErrInvalidTokenResponse) || err.Error() != want {
			t.Errorf("%s: Token = %v, want %s, without the token", body, err, want)
		}
	}
}

// ExampleNewClientCredentials fetches a token with the client credentials
// grant, caches it, and sends it on every request of an http.Client.
func ExampleNewClientCredentials() {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"access_token":"at-1","token_type":"Bearer","expires_in":3600}`); err != nil {
			log.Print(err)
		}
	}))
	api := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		fmt.Println(r.Header.Get("Authorization"))
	}))
	clientSecret := secret.New("the client secret of orders-sync")
	src, err := NewClientCredentials(&ClientCredentialsConfig{
		ClientConfig: ClientConfig{
			TokenURL:     idp.URL + "/oauth2/token",
			ClientID:     "orders-sync",
			ClientSecret: clientSecret,
			Scopes:       []string{"orders.read"},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	cached, err := NewCachedSource(src)
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: NewTransport(nil, AsSigner(cached))}
	defer idp.Close()
	defer api.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, api.URL, http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := resp.Body.Close(); err != nil {
		fmt.Println(err)
	}
	// Output: Bearer at-1
}

// ExampleNewClientCredentials_azure gets the token of an Azure service principal
// from its tenant's v2.0 endpoint, the client secret sent in the form.
func ExampleNewClientCredentials_azure() {
	login := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Println(r.URL.Path)
		fmt.Println(r.PostFormValue("client_id"), r.PostFormValue("scope"))
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"access_token":"at-1","token_type":"Bearer","expires_in":3600}`); err != nil {
			log.Print(err)
		}
	}))
	defer login.Close()
	client, loginHost := login.Client(), login.URL
	tenantID, resource := "contoso.onmicrosoft.com", "https://graph.microsoft.com"
	clientSecret := secret.New("the client secret of orders-sync")
	src, err := NewClientCredentials(&ClientCredentialsConfig{
		ClientConfig: ClientConfig{
			HTTPClient:   client,
			TokenURL:     loginHost + "/" + url.PathEscape(tenantID) + "/oauth2/v2.0/token",
			ClientID:     "orders-sync",
			ClientSecret: clientSecret,
			Scopes:       []string{resource + "/.default"},
			AuthStyle:    AuthStyleParams,
		},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	tok, err := src.Token(context.Background())
	if err != nil || tok == nil {
		fmt.Println(tok, err)
		return
	}
	fmt.Println(tok.Value.Reveal())
	// Output: /contoso.onmicrosoft.com/oauth2/v2.0/token
	// orders-sync https://graph.microsoft.com/.default
	// at-1
}

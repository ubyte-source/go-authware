package authware

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

func TestConfigValidate(t *testing.T) {
	if err := (*Config)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	ok := &Config{Mode: ModeAPIKey, APIKey: APIKeyConfig{Key: secret.New(testLongSecret)}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	if ok.Realm != "" || ok.APIKey.Header != "" {
		t.Fatalf("Validate left %+v, want its receiver without defaults", ok)
	}
}

// TestConfigValidateEveryProblem names every problem of a configuration, in order, each
// one an ErrInvalidConfig, and the length alone of a token and a key that are not set.
func TestConfigValidateEveryProblem(t *testing.T) {
	long := secret.New(testLongSecret)
	ftp := func(what, host string) string {
		return what + `: insecure URL: scheme "ftp" to host "` + host + `"`
	}
	for _, tc := range []struct {
		cfg  *Config
		want []string
	}{
		{&Config{Mode: ModeBearer}, []string{"bearer token is shorter than 32 bytes"}},
		{&Config{Mode: ModeBearer, Bearer: BearerConfig{Token: secret.New("a b")}}, []string{
			"bearer token is shorter than 32 bytes", "bearer token is not a header value without space or tab"}},
		{&Config{Mode: ModeAPIKey}, []string{"API key is shorter than 32 bytes"}},
		{&Config{Mode: ModeAPIKey, APIKey: APIKeyConfig{Key: secret.New("a\n")}}, []string{
			"API key is shorter than 32 bytes", "API key is not a header value"}},
		{&Config{Mode: ModeAPIKey, APIKey: APIKeyConfig{Key: secret.New(testLongSecret + "\x01x"), Header: "X Key"}},
			[]string{"API key is not a header value", `API key header "X Key" is not a valid header name`}},
		{&Config{Mode: ModeOAuth, OAuth: OAuthConfig{Issuer: testIssuerURL, Audience: testAudience,
			HMACSecret: secret.New("a"), JWKSURL: "ftp://idp.test"}}, []string{
			"oauth HMAC secret is shorter than 32 bytes", ftp("oauth JWKS URL", "idp.test"),
			"oauth HMAC secret and JWKS URL are exclusive"}},
		{&Config{Mode: ModeOAuth, OAuth: OAuthConfig{Issuer: "ftp://idp.test", HMACSecret: long, JWKSURL: testJWKSURL,
			Facade: FacadeConfig{ClientID: testClientID}}}, []string{
			"oauth audience is required", "oauth HMAC secret and JWKS URL are exclusive",
			ftp("oauth issuer", "idp.test")}},
		{&Config{Mode: ModeOAuth, OAuth: OAuthConfig{Audience: testAudience,
			Facade: FacadeConfig{ClientID: testClientID}}}, []string{"oauth issuer is required"}},
		{&Config{Mode: ModeOAuth, Bearer: BearerConfig{Token: secret.New("x")}, APIKey: APIKeyConfig{Header: "X-Key"},
			OAuth: OAuthConfig{JWKSURL: testJWKSURL, RequiredScopes: []string{scopeA, scopeB, "a b"},
				ClockSkew: -1, KeysCacheTTL: -1, FetchTimeout: -1, PublicURL: "x", Resource: ResourceConfig{
					Identifier:           "ftp://r.test",
					AuthorizationServers: []string{"ftp://a.test", testIssuerURL, "ftp://b.test"},
				}}}, []string{
			"Bearer settings require mode bearer", "APIKey settings require mode apikey", "oauth issuer is required",
			"oauth audience is required", `scope "a b" is not a scope token`, "oauth clock skew is negative",
			"oauth keys cache TTL is negative", "oauth fetch timeout is negative",
			"public URL: insecure URL: missing host", ftp("resource identifier", "r.test"),
			ftp("authorization server", "a.test"), ftp("authorization server", "b.test")}},
		{&Config{Mode: ModeMTLS, MTLS: MTLSConfig{AllowedSubjects: []string{testCN, "", `CN=svc\`},
			AllowedSPKIPins: [][]byte{make([]byte, 31), make([]byte, 32), nil, make([]byte, 33)}}}, []string{
			"mtls allowed subject is empty", `mtls allowed subject "CN=svc\\" is not written as a subject renders`,
			"mtls SPKI pin 0 is not a 32-byte SHA-256", "mtls SPKI pin 2 is not a 32-byte SHA-256",
			"mtls SPKI pin 3 is not a 32-byte SHA-256"}},
	} {
		prefix := ErrInvalidConfig.Error() + ": "
		want := prefix + strings.Join(tc.want, "\n"+prefix)
		err := tc.cfg.Validate()
		var joined interface{ Unwrap() []error }
		if !errors.As(err, &joined) || err.Error() != want || slices.ContainsFunc(joined.Unwrap(), func(e error) bool {
			return !errors.Is(e, ErrInvalidConfig)
		}) {
			t.Errorf("Validate() of a mode %s = %v, want %s, each problem ErrInvalidConfig", tc.cfg.Mode, err, want)
		}
	}
}

func TestConfigPrepareRejects(t *testing.T) {
	long := secret.New(testLongSecret)
	tests := []struct {
		name string
		cfg  *Config
		want string
	}{
		{"nil config", nil, "nil config"},
		{"empty mode", &Config{}, "mode is required"},
		{"no mode, a token set", &Config{Bearer: BearerConfig{Token: long}},
			"Bearer settings require mode bearer\nauthware: invalid config: mode is required"},
		{"unknown mode", &Config{Mode: "Bearer"}, `unknown mode "Bearer"`},
		{"empty mtls", &Config{Mode: ModeMTLS}, "mtls needs allowed subjects or SPKI pins"},
		{"bearer tab", &Config{Mode: ModeBearer, Bearer: BearerConfig{Token: secret.New(testLongSecret + "\tx")}},
			"bearer token is not a header value without space or tab"},
		{"bearer newline", &Config{Mode: ModeBearer, Bearer: BearerConfig{Token: secret.New(testLongSecret + "\n")}},
			"bearer token is not a header value without space or tab"},
		{"key padded", &Config{Mode: ModeAPIKey, APIKey: APIKeyConfig{Key: secret.New(" " + testLongSecret)}},
			"API key is not a header value"},
		{"key space last", &Config{Mode: ModeAPIKey, APIKey: APIKeyConfig{Key: secret.New(testLongSecret + " ")}},
			"API key is not a header value"},
		{"no issuer", &Config{Mode: ModeOAuth, OAuth: OAuthConfig{Audience: testAudience, HMACSecret: long}},
			"oauth issuer is required"},
		{"discovery without audience", &Config{Mode: ModeOAuth, OAuth: OAuthConfig{Issuer: testIssuerURL}},
			"oauth audience is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.cfg.prepare()
			if got != nil || !errors.Is(err, ErrInvalidConfig) || err.Error() != ErrInvalidConfig.Error()+": "+tc.want {
				t.Fatalf("prepare = %+v, %v, want nil, ErrInvalidConfig: %s", got, err, tc.want)
			}
		})
	}
}

func TestConfigPrepareAccepts(t *testing.T) {
	long := secret.New(testLongSecret)
	tests := map[string]*Config{
		"none, empty list": {Mode: ModeNone, MTLS: MTLSConfig{AllowedSubjects: []string{}}},
		"mtls pin":         {Mode: ModeMTLS, MTLS: MTLSConfig{AllowedSPKIPins: [][]byte{make([]byte, 32)}}},
		"oauth jwks plain issuer": {Mode: ModeOAuth, OAuth: OAuthConfig{
			Issuer: "http://idp.internal", Audience: testAudience, JWKSURL: testJWKSURL,
		}},
		"oauth uri scope": {Mode: ModeOAuth, OAuth: OAuthConfig{
			Issuer: testIssuerURL, Audience: testAudience, HMACSecret: long,
			RequiredScopes: []string{"https://api.example.com/read"},
		}},
		"oauth disco": {Mode: ModeOAuth, OAuth: OAuthConfig{Issuer: "http://localhost:8080/", Audience: testAudience}},
		"oauth facade": {Mode: ModeOAuth, OAuth: OAuthConfig{
			Issuer: testIssuerURL, Audience: testAudience, PublicURL: "https://api.example.com:8443",
			Facade:         FacadeConfig{ClientID: testClientID, ScopePrefix: "api://app"},
			RequiredScopes: []string{"read", "api://app/write", scopeOpenID},
		}},
	}
	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := cfg.prepare(); err != nil {
				t.Fatalf("prepare = %v, want nil", err)
			}
		})
	}
}

// TestConfigPrepareAcceptsEverySetting keeps every optional setting of OAuth as it is,
// all at once, beside each source of the keys, with authorization servers and with a
// facade.
func TestConfigPrepareAcceptsEverySetting(t *testing.T) {
	for source, o := range map[string]OAuthConfig{
		"HMAC secret": {Issuer: testNameIssuer, HMACSecret: secret.New(testLongSecret)},
		"JWKS URL":    {Issuer: testNameIssuer, JWKSURL: testJWKSURL},
		"discovery":   {Issuer: testIssuerURL},
	} {
		o.Audience, o.RequiredScopes, o.RequireAccessTokenType = testMCPServer, []string{testRead, testWrite}, true
		o.ClockSkew, o.KeysCacheTTL, o.FetchTimeout = time.Minute, 48*time.Hour, time.Second
		o.PublicURL, o.TrustForwardedProto = testPublicURL, true
		o.Resource = ResourceConfig{Identifier: testMCPResource, Name: "API", Documentation: "https://docs.example"}
		withServers, withFacade := o, o
		withServers.Resource.AuthorizationServers = []string{"https://servers.example"}
		withFacade.Issuer, withFacade.Facade = testIssuerURL, FacadeConfig{ClientID: testFacadeClient,
			ClientSecret: secret.New(testFacadeSecret), ScopePrefix: testScopePrefix, UpstreamResource: testUpstreamRes}
		for _, want := range []OAuthConfig{withServers, withFacade} {
			got, err := (&Config{Mode: ModeOAuth, OAuth: want}).prepare()
			if err != nil || !reflect.DeepEqual(got.OAuth, want) {
				t.Errorf("prepare(every setting, %s, facade client %q) = %+v, %v, want the settings as they are",
					source, want.Facade.ClientID, got, err)
			}
		}
	}
}

// TestConfigPrepareAcceptsEveryMode keeps the settings of no section in every mode.
func TestConfigPrepareAcceptsEveryMode(t *testing.T) {
	for mode, cfg := range staticConfigs() {
		cfg.Realm, cfg.HTTPClient, cfg.ErrorLog = "api", &http.Client{}, slog.New(slog.DiscardHandler)
		got, err := cfg.prepare()
		if err != nil || got.Realm != "api" || got.HTTPClient != cfg.HTTPClient || got.ErrorLog != cfg.ErrorLog {
			t.Errorf("prepare(mode %s) = %+v, %v, want the realm, the client and the log as they are", mode, got, err)
		}
	}
}

// The clock skew applyDefaults sets, and the shortest secret accepted.
const (
	wantClockSkew = 30 * time.Second
	secretFloor   = 32
)

// testAudience is the audience of the configuration tests.
const testAudience = "a"

func TestConfigApplyDefaults(t *testing.T) {
	c := &Config{OAuth: OAuthConfig{Issuer: testIssuerURL}, APIKey: APIKeyConfig{Header: "x-my-key"}}
	c.applyDefaults()
	o := c.OAuth
	if c.Realm != "restricted" || c.APIKey.Header != "X-My-Key" || o.ClockSkew != wantClockSkew ||
		o.KeysCacheTTL != wantKeysTTL || o.FetchTimeout != wantFetchTimeout {
		t.Fatalf("applyDefaults = %+v, want realm, canonical header, skew, TTL and timeout defaults", c)
	}
	if len(o.Resource.AuthorizationServers) != 1 || o.Resource.AuthorizationServers[0] != testIssuerURL {
		t.Fatalf("AuthorizationServers = %v, want [%s]", o.Resource.AuthorizationServers, testIssuerURL)
	}
	c = &Config{APIKey: APIKeyConfig{}}
	c.applyDefaults()
	if c.APIKey.Header != "X-Api-Key" || c.OAuth.Resource.AuthorizationServers != nil {
		t.Fatalf("applyDefaults = %+v, want header X-Api-Key and no authorization servers", c)
	}
}

func TestAdvertisable(t *testing.T) {
	for issuerURL, want := range map[string]bool{
		testIssuerURL: true, "http://localhost:8080/": true, "": false, testNameIssuer: false,
		"http://idp.internal": false,
	} {
		if got := advertisable(issuerURL); got != want {
			t.Errorf("advertisable(%q) = %t, want %t", issuerURL, got, want)
		}
	}
}

// TestConfigCloneIsIndependent copies every value of the lists of c, which its caller
// then edits.
func TestConfigCloneIsIndependent(t *testing.T) {
	config := func() *Config {
		return &Config{
			OAuth: OAuthConfig{
				RequiredScopes: []string{testRead, testScopeMemory},
				Resource:       ResourceConfig{AuthorizationServers: []string{testIssuerURL, testNameIssuer}},
			},
			MTLS: MTLSConfig{
				AllowedSubjects: []string{testUser, testAdmin},
				AllowedSPKIPins: [][]byte{[]byte(testRealm), []byte("pin\n")},
			},
		}
	}
	c := config()
	out := c.clone()
	for _, list := range [][]string{
		c.OAuth.RequiredScopes, c.OAuth.Resource.AuthorizationServers, c.MTLS.AllowedSubjects,
	} {
		list[0], list[1] = anyValue, anyValue
	}
	for _, pin := range c.MTLS.AllowedSPKIPins {
		pin[0] = 'x'
	}
	clear(c.MTLS.AllowedSPKIPins)
	if want := config(); !reflect.DeepEqual(out, want) {
		t.Fatalf("clone = %+v, want %+v after edits of the original", out, want)
	}
}

// TestConfigRefuseForeignEveryField sets each field of each mode section
// alone, down to the fields of nested structs: each is a setting that a
// Config of any other mode refuses, once, and that its own mode does not.
func TestConfigRefuseForeignEveryField(t *testing.T) {
	for _, section := range []struct {
		mode  Mode
		field string
	}{
		{ModeBearer, "Bearer"}, {ModeAPIKey, "APIKey"}, {ModeOAuth, "OAuth"}, {ModeMTLS, "MTLS"},
	} {
		want := fmt.Sprintf("invalid config: %s settings require mode %s", section.field, section.mode)
		for _, path := range leafFields(reflect.TypeFor[Config](), section.field) {
			cfg := &Config{}
			setField(t, reflect.ValueOf(cfg).Elem(), path)
			for _, mode := range []Mode{ModeNone, ModeBearer, ModeAPIKey, ModeOAuth, ModeMTLS, "", anyValue} {
				cfg.Mode = mode
				err := cfg.Validate()
				got := fmt.Sprintf("Validate(mode %q, %s set) = %v", mode, path, err)
				refused := strings.Count(got, "settings require mode")
				switch {
				case mode == section.mode && refused != 0:
					t.Errorf("%s, want its own section accepted", got)
				case mode != section.mode &&
					(refused != 1 || !errors.Is(err, ErrInvalidConfig) || !strings.Contains(got, want)):
					t.Errorf("%s, want only %q refused", got, want)
				}
			}
		}
	}
}

// leafFields lists the paths, dotted from name, of the fields of the named
// field of t that are not structs holding fields of their own.
func leafFields(t reflect.Type, name string) []string {
	f, _ := t.FieldByName(name)
	if f.Type.Kind() != reflect.Struct || f.Type == reflect.TypeFor[secret.Value]() {
		return []string{name}
	}
	var out []string
	for i := range f.Type.NumField() {
		for _, leaf := range leafFields(f.Type, f.Type.Field(i).Name) {
			out = append(out, name+"."+leaf)
		}
	}
	return out
}

// setField gives the field at path of v, a struct, a non-zero value.
func setField(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	f := v.FieldByName(strings.Split(path, ".")[0])
	if _, rest, nested := strings.Cut(path, "."); nested {
		setField(t, f, rest)
		return
	}
	switch value := f.Addr().Interface().(type) {
	case *string:
		*value = anyValue
	case *bool:
		*value = true
	case *time.Duration:
		*value = time.Second
	case *[]string:
		*value = []string{anyValue}
	case *[][]byte:
		*value = [][]byte{{1}}
	case *secret.Value:
		*value = secret.New(anyValue)
	default:
		t.Fatalf("setField(%s) of type %s = no value, want a non-zero value of every settable type", path, f.Type())
	}
}

func TestMinSecretLen(t *testing.T) {
	for n, short := range map[int]bool{secretFloor - 1: true, secretFloor: false} {
		v := secret.New(strings.Repeat("k", n))
		oauth := validOAuth()
		oauth.OAuth.HMACSecret = v
		for _, cfg := range []*Config{
			{Mode: ModeBearer, Bearer: BearerConfig{Token: v}},
			{Mode: ModeAPIKey, APIKey: APIKeyConfig{Key: v}},
			oauth,
		} {
			if _, err := New(cfg); short != errors.Is(err, ErrInvalidConfig) {
				t.Errorf("New(%s with %d bytes) = %v, want ErrInvalidConfig %v", cfg.Mode, n, err, short)
			}
		}
	}
}

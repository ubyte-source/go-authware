package authware

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/secret"
)

const (
	wantEnvConfig = "ConfigFromEnv = %v, want a config"
	envTestList   = "AUTH_TEST_LIST"
)

// oddText is a text that a trim, a change of case, a repair of its UTF-8, a dropped
// control byte and a cut at 64 bytes all alter; a test ends it in "/" or in "=".
const oddText = " \x01\xffOdd bytes, and more of them than the 64 that a cut might keep of a text"

// clearAuthEnv unsets every AUTH_ variable for the duration of the test.
func clearAuthEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "AUTH_") {
			t.Setenv(name, "")
		}
	}
}

// pinEncodings returns the encodings of the pins that fullEnv sets, one for each.
func pinEncodings() []*base64.Encoding {
	return []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	}
}

// testPins are the SPKI pins fullEnv sets: each needs padding and has the characters in
// which the standard alphabet and that of a URL differ.
func testPins() [][]byte {
	pins := make([][]byte, len(pinEncodings()))
	for i := range pins {
		pins[i] = bytes.Repeat([]byte{0xFB, 0xEF, 0xFF, byte(i)}, sha256.Size/4)
	}
	return pins
}

// envText returns the text that fullEnv gives the variable name.
func envText(name string) string { return oddText + name + "/" }

// fullEnv sets every variable ConfigFromEnv reads to a value it accepts, which for a
// text is any one.
func fullEnv() map[string]string {
	encodings, pins := pinEncodings(), testPins()
	encoded := make([]string, len(pins))
	for i, pin := range pins {
		encoded[i] = encodings[i].EncodeToString(pin)
	}
	env := map[string]string{
		"AUTH_OAUTH_REQUIRED_SCOPES": " " + testRead + ` , \\ `, "AUTH_OAUTH_REQUIRE_AT_JWT": "true",
		"AUTH_OAUTH_CLOCK_SKEW": "1m0.5s", "AUTH_OAUTH_KEYS_CACHE_TTL": "2m0.5s", "AUTH_OAUTH_FETCH_TIMEOUT": "300ms",
		"AUTH_OAUTH_TRUST_FORWARDED_PROTO": "1", "AUTH_OAUTH_AUTHORIZATION_SERVERS": "a,b",
		"AUTH_MTLS_ALLOWED_SUBJECTS": `a\;b\\; ` + testAdminDN, "AUTH_MTLS_SPKI_PINS": strings.Join(encoded, ", "),
	}
	for _, name := range []string{
		"AUTH_MODE", "AUTH_REALM", "AUTH_BEARER_TOKEN", "AUTH_APIKEY", "AUTH_APIKEY_HEADER", "AUTH_OAUTH_ISSUER",
		"AUTH_OAUTH_AUDIENCE", "AUTH_OAUTH_JWKS_URL", "AUTH_OAUTH_HMAC_SECRET", "AUTH_OAUTH_PUBLIC_URL",
		"AUTH_OAUTH_RESOURCE", "AUTH_OAUTH_RESOURCE_NAME", "AUTH_OAUTH_RESOURCE_DOCUMENTATION",
		"AUTH_OAUTH_FACADE_CLIENT_ID", "AUTH_OAUTH_FACADE_CLIENT_SECRET", "AUTH_OAUTH_FACADE_SCOPE_PREFIX",
		"AUTH_OAUTH_FACADE_UPSTREAM_RESOURCE",
	} {
		env[name] = envText(name)
	}
	return env
}

func TestConfigFromEnv(t *testing.T) {
	clearAuthEnv(t)
	for k, v := range fullEnv() {
		t.Setenv(k, v)
	}
	got, err := ConfigFromEnv("")
	if err != nil {
		t.Fatalf(wantEnvConfig, err)
	}
	want := &Config{
		Mode: Mode(envText("AUTH_MODE")), Realm: envText("AUTH_REALM"),
		Bearer: BearerConfig{Token: secret.New(envText("AUTH_BEARER_TOKEN"))},
		APIKey: APIKeyConfig{Key: secret.New(envText("AUTH_APIKEY")), Header: envText("AUTH_APIKEY_HEADER")},
		MTLS:   MTLSConfig{AllowedSubjects: []string{`a\;b\\`, testAdminDN}, AllowedSPKIPins: testPins()},
		OAuth: OAuthConfig{
			Issuer: envText("AUTH_OAUTH_ISSUER"), Audience: envText("AUTH_OAUTH_AUDIENCE"),
			JWKSURL: envText("AUTH_OAUTH_JWKS_URL"), HMACSecret: secret.New(envText("AUTH_OAUTH_HMAC_SECRET")),
			RequiredScopes: []string{testRead, `\\`}, RequireAccessTokenType: true,
			ClockSkew: time.Minute + time.Second/2, KeysCacheTTL: 2*time.Minute + time.Second/2,
			FetchTimeout: 300 * time.Millisecond, PublicURL: envText("AUTH_OAUTH_PUBLIC_URL"),
			TrustForwardedProto: true,
			Resource: ResourceConfig{
				Identifier: envText("AUTH_OAUTH_RESOURCE"), Name: envText("AUTH_OAUTH_RESOURCE_NAME"),
				Documentation:        envText("AUTH_OAUTH_RESOURCE_DOCUMENTATION"),
				AuthorizationServers: []string{"a", "b"},
			},
			Facade: FacadeConfig{
				ClientID:         envText("AUTH_OAUTH_FACADE_CLIENT_ID"),
				ClientSecret:     secret.New(envText("AUTH_OAUTH_FACADE_CLIENT_SECRET")),
				ScopePrefix:      envText("AUTH_OAUTH_FACADE_SCOPE_PREFIX"),
				UpstreamResource: envText("AUTH_OAUTH_FACADE_UPSTREAM_RESOURCE"),
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ConfigFromEnv = %+v, want %+v", got, want)
	}
}

func TestConfigFromEnvEmpty(t *testing.T) {
	clearAuthEnv(t)
	cfg, err := ConfigFromEnv("")
	if want := (&Config{MTLS: MTLSConfig{AllowedSPKIPins: [][]byte{}}}); err != nil || !reflect.DeepEqual(cfg, want) {
		t.Fatalf("ConfigFromEnv = %+v, %v, want the empty config %+v", cfg, err, want)
	}
}

// TestConfigFromEnvRejects names each malformed variable once, in the order read, and
// none of their values.
func TestConfigFromEnvRejects(t *testing.T) {
	bad := []struct{ name, value, problem string }{
		{"AUTH_OAUTH_REQUIRED_SCOPES", "read,,write", "has an empty element"},
		{"AUTH_OAUTH_CLOCK_SKEW", "30", "is not a duration"},
		{"AUTH_OAUTH_KEYS_CACHE_TTL", "5M", "is not a duration"},
		{"AUTH_OAUTH_FETCH_TIMEOUT", "10s ", "is not a duration"},
		{"AUTH_OAUTH_REQUIRE_AT_JWT", "tRUE", "is not a boolean"},
		{"AUTH_OAUTH_TRUST_FORWARDED_PROTO", "true ", "is not a boolean"},
		{"AUTH_MTLS_ALLOWED_SUBJECTS", `CN=svc\`, "has an element ending in a lone backslash"},
		{"AUTH_MTLS_SPKI_PINS", "not*base64,nor*this", "holds a pin that is not base64"},
	}
	clearAuthEnv(t)
	refusals := make([]string, len(bad))
	for i, b := range bad {
		t.Setenv(b.name, b.value)
		refusals[i] = "authware: invalid config: " + b.name + " " + b.problem
	}
	cfg, err := ConfigFromEnv("")
	if want := strings.Join(refusals, "\n"); cfg != nil || !errors.Is(err, ErrInvalidConfig) || err.Error() != want {
		t.Fatalf("ConfigFromEnv = %v, %v, want nil and %s", cfg, err, want)
	}
}

func TestConfigFromEnvPrefix(t *testing.T) {
	const prefix = oddText + "/"
	clearAuthEnv(t)
	t.Setenv("AUTH_MODE", "oauth")
	t.Setenv(prefix+"AUTH_MODE", "bearer")
	t.Setenv(prefix+"AUTH_BEARER_TOKEN", testLongSecret)
	t.Setenv(prefix+"AUTH_OAUTH_CLOCK_SKEW", "soon")
	cfg, err := ConfigFromEnv(prefix)
	if cfg != nil || !errors.Is(err, ErrInvalidConfig) ||
		!strings.Contains(err.Error(), prefix+"AUTH_OAUTH_CLOCK_SKEW") {
		t.Fatalf("ConfigFromEnv = %v, %v; want an error naming the prefixed variable", cfg, err)
	}
	t.Setenv(prefix+"AUTH_OAUTH_CLOCK_SKEW", "")
	cfg, err = ConfigFromEnv(prefix)
	if err != nil {
		t.Fatalf(wantEnvConfig, err)
	}
	if cfg.Mode != ModeBearer || cfg.Bearer.Token.Reveal() != testLongSecret {
		t.Fatalf("prefixed config = %+v, want mode bearer with the prefixed token", cfg)
	}
}

// TestEnvNames puts the prefix before each name.
func TestEnvNames(t *testing.T) {
	const prefix = oddText + "/"
	names := EnvNames("")
	prefixed := make([]string, 0, len(names))
	for _, name := range names {
		prefixed = append(prefixed, prefix+name)
	}
	if got := EnvNames(prefix); !slices.Equal(got, prefixed) {
		t.Fatalf("EnvNames(%q) = %q, want %q", prefix, got, prefixed)
	}
}

// TestEnvNamesRead sets each variable EnvNames lists alone and requires the
// Config ConfigFromEnv reads to change.
func TestEnvNamesRead(t *testing.T) {
	clearAuthEnv(t)
	blank, err := ConfigFromEnv("")
	if err != nil {
		t.Fatalf(wantEnvConfig, err)
	}
	values := fullEnv()
	for _, name := range EnvNames("") {
		clearAuthEnv(t)
		t.Setenv(name, values[name])
		if got, err := ConfigFromEnv(""); err != nil || reflect.DeepEqual(got, blank) ||
			got.Mode != "" && name != "AUTH_MODE" {
			t.Errorf("%s=%s: ConfigFromEnv = %+v, %v; want the variable read and no mode inferred", name, values[name],
				got, err)
		}
	}
}

// TestEnvNamesDocumented requires the example environment to name exactly
// the variables EnvNames lists, and the readme to name each of them.
func TestEnvNamesDocumented(t *testing.T) {
	example, err := os.ReadFile(".env.example")
	if err != nil {
		t.Fatalf("ReadFile(.env.example) = %v, want the example", err)
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("ReadFile(README.md) = %v, want the README", err)
	}
	lines := regexp.MustCompile(`(?m)^(?:# )?(AUTH_[A-Z_]+)=`).FindAllSubmatch(example, -1)
	listed := make([]string, 0, len(lines))
	for _, m := range lines {
		listed = append(listed, string(m[1]))
	}
	slices.Sort(listed)
	want := slices.Sorted(slices.Values(EnvNames("")))
	if !slices.Equal(listed, want) {
		t.Errorf(".env.example names %q, want %q", listed, want)
	}
	for _, name := range want {
		if !bytes.Contains(readme, []byte(name)) {
			t.Errorf("README.md names %s = false, want true", name)
		}
	}
}

// newEnvReader returns a reader of the process environment.
func newEnvReader() *envReader {
	return &envReader{lookup: os.Getenv, p: problems.New(ErrInvalidConfig)}
}

// TestEnvReaderFlag reads the words of strconv.ParseBool, an empty value as false, and
// no other word.
func TestEnvReaderFlag(t *testing.T) {
	const envTestFlag = "AUTH_TEST_FLAG"
	for v, want := range map[string]struct{ flag, refused bool }{
		"": {}, "true": {flag: true}, "1": {flag: true}, "false": {}, "0": {}, "yes": {refused: true},
		"no": {refused: true},
	} {
		t.Setenv(envTestFlag, v)
		e := newEnvReader()
		if got, found := e.flag(envTestFlag), recorded(e.p); got != want.flag || (len(found) != 0) != want.refused {
			t.Errorf("flag(%q) = %t with the problems %v, want %+v", v, got, found, want)
		}
	}
}

func TestEnvReaderListRejects(t *testing.T) {
	const lone = "has an element ending in a lone backslash"
	for v, reason := range map[string]string{
		"a,": "has an empty element", " ,a": "has an empty element", "a, ,b": "has an empty element",
		" ": "has an empty element",
		`\`: lone, `x\,y\`: lone, `y,x\\\`: lone,
	} {
		t.Setenv(envTestList, v)
		e := newEnvReader()
		got := e.list(envTestList, ',')
		if found := recorded(e.p); got != nil || len(found) != 1 || !errors.Is(found[0], ErrInvalidConfig) ||
			!strings.Contains(found[0].Error(), "AUTH_TEST_LIST "+reason) {
			t.Errorf("list(%q) = %v, %v; want nil and one problem: AUTH_TEST_LIST %s", v, got, found, reason)
		}
	}
}

// FuzzSplitList checks splitList against a two-pass reference: mark the
// escaped bytes, then cut at the unmarked separators and trim unmarked spaces.
func FuzzSplitList(f *testing.F) {
	for _, seed := range []string{
		"", "CN=a,O=b; CN=c", ` CN=a\;b ;CN=c`, `CN=a\ ; CN=b`, `a\\;b`, `x\`, " ; ", "A;\tb\t", `\ a ; b`,
		` a\\ ;b`, `CN=a\,b`, "a;b;c;d", ";\u00e0",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := splitList(s, ';'), splitListReference(s, ';'); !slices.Equal(got, want) {
			t.Fatalf("splitList(%q) = %q, want %q", s, got, want)
		}
	})
}

// splitListReference splits s at each unescaped sep and trims the unescaped
// spaces around each element, marking escaped bytes in a first pass.
func splitListReference(s string, sep byte) []string {
	escaped := escapedBytes(s)
	var out []string
	start := 0
	for i := range len(s) + 1 {
		if i == len(s) || (!escaped[i] && s[i] == sep) {
			out = append(out, trimUnescaped(s, escaped, start, i))
			start = i + 1
		}
	}
	return out
}

// escapedBytes marks each backslash of s and the byte it escapes.
func escapedBytes(s string) []bool {
	escaped := make([]bool, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			escaped[i] = true
			if i+1 < len(s) {
				i++
				escaped[i] = true
			}
		}
	}
	return escaped
}

// trimUnescaped returns s[lo:hi] without the unescaped spaces at its ends.
func trimUnescaped(s string, escaped []bool, lo, hi int) string {
	for lo < hi && !escaped[lo] && s[lo] == ' ' {
		lo++
	}
	for hi > lo && !escaped[hi-1] && s[hi-1] == ' ' {
		hi--
	}
	return s[lo:hi]
}

// ExampleConfigFromEnv reads the EXAMPLE_AUTH_* variables; with no mode set,
// New refuses the configuration instead of admitting every request.
func ExampleConfigFromEnv() {
	cfg, err := ConfigFromEnv("EXAMPLE_")
	if err != nil {
		log.Fatal(err)
	}
	gate, err := New(cfg)
	fmt.Println(gate == nil, errors.Is(err, ErrInvalidConfig))
	// Output: true true
}

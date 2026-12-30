package cred

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
	"github.com/ubyte-source/go-authware/v2/secret"
)

func TestCheckMetadataURL(t *testing.T) {
	accept := []string{
		"http://METADATA.google.internal",
		"http://[fe80::1%25eth0]/token",
		"http://169.254.170.2/token/",
		"https://metadata.example/token?x=",
	}
	for _, raw := range accept {
		if u, err := checkMetadataURL(raw); err != nil || u.String() != raw {
			t.Errorf("checkMetadataURL(%q) = %v, %v, want it back", raw, u, err)
		}
	}
	reject := []string{
		"http:///token",
		"http://user:pw@169.254.169.254/token",
		"httpx://169.254.169.254/token",
		"ahttp://169.254.169.254/token",
		"http://10.0.0.1/token",
		"http://a.metadata.google.internal/token",
		"http://metadata.google.internal./token",
		"http://0.0.0.0/token",
		"http://224.0.0.1/token",
		"http://[::ffff:127.0.0.1]/token",
		"://",
	}
	for _, raw := range reject {
		u, err := checkMetadataURL(raw)
		if u != (url.URL{}) || !errors.Is(err, ErrInsecureTokenURL) || !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%q: %v, %v, want the zero URL and ErrInsecureTokenURL", raw, u, err)
		}
	}
	for _, host := range near("metadata.google.internal")[2:] {
		if isMetadataHost(host) {
			t.Errorf("isMetadataHost(%q) = true, want false", host)
		}
	}
}

// newMetadata returns a source for target whose token is the answer body.
func newMetadata(tb testing.TB, target string) *metadataSource {
	tb.Helper()
	u, err := url.Parse(target)
	if err != nil {
		tb.Fatalf("Parse(%q) = %v, want a URL", target, err)
	}
	return &metadataSource{
		client:  netguard.Client(nil, wantTimeout),
		parse:   func(body string) (*Token, error) { return &Token{Value: secret.New(body)}, nil },
		service: "probe",
		target:  u,
		header:  "X-Probe",
		value:   "1",
	}
}

// TestMetadataSourceTokenPassesTheContext sends the request under the context
// Token gets, for several goroutines at once.
func TestMetadataSourceTokenPassesTheContext(t *testing.T) {
	m := newMetadata(t, idpEndpoint)
	transport := &markedTransport{}
	m.client = &http.Client{Transport: transport}
	atOnce(func() {
		if _, err := m.Token(markedContext(t)); err != nil {
			t.Errorf("Token = %v, want nil", err)
		}
	})
	if n := transport.marked.Load(); n != racers {
		t.Fatalf("marked requests = %d, want one for each of %d callers", n, racers)
	}
}

// TestMetadataSourceTokenOversized reads a success answer of 1 MiB and refuses one a
// byte longer as an invalid response.
func TestMetadataSourceTokenOversized(t *testing.T) {
	body := oddText + strings.Repeat("=", mib-len(oddText))
	exact := newRecording(t, answer(http.StatusOK, body))
	if tok, err := newMetadata(t, exact.srv.URL).Token(t.Context()); err != nil || tok.Value.Reveal() != body {
		t.Fatalf("1 MiB success = %v, want its body as the token", err)
	}
	huge := newRecording(t, answer(http.StatusOK, strings.Repeat("x", mib+1)))
	_, err := newMetadata(t, huge.srv.URL).Token(t.Context())
	if !errors.Is(err, ErrInvalidTokenResponse) || errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("oversized success err = %v, want ErrInvalidTokenResponse alone", err)
	}
}

// hugeAnswer starts a server answering status and a body over 1 MiB in 4 KiB
// writes, which end once the client hangs up.
func hugeAnswer(tb testing.TB, status int) *httptest.Server {
	tb.Helper()
	chunk := strings.Repeat("x", 4<<10)
	return serve(tb, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		for range mib/len(chunk) + 1 {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	})
}

// TestMetadataSourceTokenErrors names the service in the failure of a request and in
// the refusal of an answer, and keeps its cause: the status, also of one over 1 MiB.
func TestMetadataSourceTokenErrors(t *testing.T) {
	_, err := newMetadata(t, "http://127.0.0.1:1/x").Token(t.Context())
	if !errors.As(err, new(*url.Error)) || !strings.HasPrefix(err.Error(), "cred: probe: ") {
		t.Fatalf("refused connection err = %v, want *url.Error named after the service", err)
	}
	var oe *OAuth2Error
	for _, status := range []int{http.StatusForbidden, http.StatusMultipleChoices} {
		rec := newRecording(t, answer(status, "no identity"))
		_, err = newMetadata(t, rec.srv.URL).Token(t.Context())
		if !errors.As(err, &oe) || *oe != (OAuth2Error{Status: status, Description: "no identity"}) ||
			!strings.HasPrefix(err.Error(), "cred: probe: ") {
			t.Fatalf("answer %d err = %v, want *OAuth2Error of its status and text named after the service", status,
				err)
		}
	}
	_, err = newMetadata(t, hugeAnswer(t, http.StatusServiceUnavailable).URL).Token(t.Context())
	if !errors.As(err, &oe) || oe.Status != http.StatusServiceUnavailable {
		t.Fatalf("answer 503 over 1 MiB err = %v, want *OAuth2Error of its status", err)
	}
}

func TestParseEpoch(t *testing.T) {
	if got, err := parseEpoch(`1`, errExpNotPositive); err != nil || !got.Equal(time.Unix(1, 0)) {
		t.Errorf("parseEpoch(1) = %v, %v, want the first second", got, err)
	}
	for _, raw := range []string{`0`, `"0"`, `"-9223372036854775809"`} {
		if got, err := parseEpoch(raw, errExpNotPositive); !got.IsZero() || !errors.Is(err, errExpNotPositive) {
			t.Errorf("parseEpoch(%s) = %v, %v, want the refusal of a non-positive exp", raw, got, err)
		}
	}
}

func TestParseEpochCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// a fractional now tells the cap from its whole second
		time.Sleep(time.Second / 2)
		limit := time.Now().Add(maxLifetime)
		for raw, want := range map[string]time.Time{
			strconv.FormatInt(limit.Unix()-1, decimalBase): time.Unix(limit.Unix()-1, 0),
			strconv.FormatInt(limit.Unix(), decimalBase):   time.Unix(limit.Unix(), 0),
			strconv.FormatInt(limit.Unix()+1, decimalBase): limit,
		} {
			if got, err := parseEpoch(raw, errExpNotPositive); err != nil || !got.Equal(want) {
				t.Errorf("%s: %v, %v, want %v", raw, got, err, want)
			}
		}
	})
}

func FuzzParseEpoch(f *testing.F) {
	for _, seed := range []string{`1700000000`, `"1700000000"`, `null`, `0`, `-5`, `1.5`, `"1.5"`, `"1e3"`,
		`9223372036854775807`, `9223372036854775808`, `"99999999999999999999"`, `-99999999999999999999`, `""`, `"null"`,
		`1.0`, `1e3`, `99999999999999999999.5`, `1700000000000`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		// parseEpoch reads member values of validated documents only.
		if !json.Valid([]byte(raw)) || !utf8.ValidString(raw) || strings.TrimSpace(raw) != raw {
			return
		}
		before := time.Now()
		got, err := parseEpoch(raw, errExpNotPositive)
		checkEpoch(t, raw, got, err, before)
	})
}

// checkEpoch fails unless parseEpoch, called with raw at before, answered
// got and err as the grammar of positive Unix seconds demands.
func checkEpoch(t *testing.T, raw string, got time.Time, err error, before time.Time) {
	t.Helper()
	if err != nil {
		checkEpochRefused(t, raw, got, err)
		return
	}
	if raw != jsonNull {
		checkExpiry(t, raw, got, before)
		return
	}
	if !got.IsZero() {
		t.Fatalf("null: %v, want the zero time", got)
	}
}

// checkEpochRefused fails unless raw is not canonical and parseEpoch refused
// it with the zero time and the refusal it was given.
func checkEpochRefused(t *testing.T, raw string, got time.Time, err error) {
	t.Helper()
	if _, canonical := canonicalEpoch(raw); canonical || !got.IsZero() || !errors.Is(err, errExpNotPositive) {
		t.Fatalf("%s: %v, %v, want the refusal of a non-positive exp", raw, got, err)
	}
}

// TestPositiveSeconds reads an integer beyond int64 as its largest value, and refuses
// one that is not positive, or beyond int64 with a sign, with zero.
func TestPositiveSeconds(t *testing.T) {
	for text, want := range map[string]int64{
		"9223372036854775808": math.MaxInt64, "+9223372036854775808": 0, "-1": 0,
	} {
		if n, ok := positiveSeconds(text); n != want || ok != (want > 0) {
			t.Errorf("positiveSeconds(%s) = %d, %t; want %d, %t", text, n, ok, want, want > 0)
		}
	}
}

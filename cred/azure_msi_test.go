package cred

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAzureMSIConfigValidate(t *testing.T) {
	if err := (*AzureMSIConfig)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	if err := (&AzureMSIConfig{Resource: "r"}).Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	const (
		insecure = `insecure token URL: scheme "http" to host "imds.example"`
		resource = "missing Azure resource"
		negative = "timeout is negative"
	)
	for _, tc := range []struct {
		cfg      *AzureMSIConfig
		problems []string
	}{
		{&AzureMSIConfig{Endpoint: "http://imds.example/?a=%zz", Timeout: -1}, []string{insecure, resource, negative}},
		{&AzureMSIConfig{Endpoint: "http://imds.example/", Resource: "r"}, []string{insecure}},
		{&AzureMSIConfig{Endpoint: "http://169.254.169.254/?a=%zz", Resource: "r"},
			[]string{`metadata URL query: invalid URL escape "%zz"`}},
		{&AzureMSIConfig{ClientID: "c"}, []string{resource}},
		{&AzureMSIConfig{Resource: "r", Timeout: -1}, []string{negative}},
	} {
		_, err := NewAzureMSI(tc.cfg)
		checkProblems(t, err, tc.cfg.Validate(), tc.problems...)
	}
}

func TestNewAzureMSI(t *testing.T) {
	if _, err := NewAzureMSI(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewAzureMSI(nil) = %v, want ErrInvalidConfig", err)
	}
}

// TestNewAzureMSIToken asks with the client of the config and keeps the query of
// Endpoint, the parameters the source sets overriding those it holds.
func TestNewAzureMSIToken(t *testing.T) {
	client, last := clientOf(`{"access_token":"` + wantAccess + `","expires_in":"9","expires_on":"1700000000"}`)
	const query = "?x&client_id=old&=d&resource=old&api-version=1&x=%41+b=c="
	for _, tc := range []struct{ clientID, sent, resource string }{
		{"", "old", oddText + "/"}, {oddText + "/", oddText + "/", oddText + "="}, {oddText + "=", oddText + "=", "r"},
	} {
		src, err := NewAzureMSI(&AzureMSIConfig{HTTPClient: client, Endpoint: "https://imds.example/token" + query,
			Resource: tc.resource, ClientID: tc.clientID})
		if err != nil {
			t.Fatalf("NewAzureMSI = %v, want a source", err)
		}
		tok := nextToken(t, src)
		if tok.Value.Reveal() != wantAccess || !tok.Expires.Equal(time.Unix(expiresOn, 0)) {
			t.Errorf("token = %q expiring %v, want %s expiring at 1700000000", tok.Value.Reveal(), tok.Expires,
				wantAccess)
		}
		want := "https://imds.example/token?=d&api-version=2018-02-01&client_id=" + url.QueryEscape(tc.sent) +
			"&resource=" + url.QueryEscape(tc.resource) + "&x=&x=A+b%3Dc%3D"
		checkGet(t, last(), want, "Metadata", "true")
	}
}

func TestNewAzureMSITokenErrors(t *testing.T) {
	rec := newRecording(t, answer(http.StatusBadRequest, `{"error":"invalid_resource","error_description":"unknown"}`))
	src, err := NewAzureMSI(&AzureMSIConfig{Endpoint: rec.srv.URL, Resource: "r"})
	if err != nil {
		t.Fatalf("NewAzureMSI = %v, want a source", err)
	}
	var oe *OAuth2Error
	if _, err := src.Token(t.Context()); !errors.As(err, &oe) || oe.Status != http.StatusBadRequest ||
		oe.Code != "invalid_resource" || oe.Description != "unknown" ||
		!strings.HasPrefix(err.Error(), "cred: azure managed identity: ") {
		t.Fatalf("Token = %v, want the 400 invalid_resource answer named after the service", err)
	}
}

// TestParseMSIResponseNamesTheFault reports why an answer was refused.
func TestParseMSIResponseNamesTheFault(t *testing.T) {
	for member, reason := range map[string]string{
		"expires_in": "expires_in is not a positive number", "expires_on": "expires_on is not a positive integer",
	} {
		tok, err := parseMSIResponse(`{"access_token":"at","` + member + `":"soon"}`)
		if want := "invalid token response: " + reason; tok != nil || !errors.Is(err, ErrInvalidTokenResponse) ||
			err.Error() != want {
			t.Errorf("parseMSIResponse(bad %s) = %v, %v, want %q", member, tok, err, want)
		}
	}
}

func FuzzParseMSIResponse(f *testing.F) {
	for _, seed := range []string{
		`{"access_token":"at","expires_in":"3600","expires_on":"1700000000"}`,
		`{"access_token":"at","expires_on":null}`, `{"access_token":"at","expires_in":1e-700000000}`,
		`{"access_token":"a\nb"}`, `{"access_token":"at","token_type":"Be arer"}`, `{"access_token":"at"} x`, `[]`,
		`{"access_token":"at","token_type":"bEARER"}`,
		`{"access_token":"at","ACCESS_TOKEN":"zz"}`, `{"access_token":"at","expires_on":"99999999999999999999"}`,
		`{"access_token":"at","expires_in":3600,"expires_on":null}`, `{"access_token":"at","expires_on":"soon"}`,
		`{"access_token":"at","expires_on":0}`, `{"access_token":"at","expires_on":"-5"}`,
		`{"expires_on":99999999999,"expires_in":"60","ext_expires_in":"60","access_token":"at","not_before":"1"}`,
	} {
		f.Add(seed)
	}
	for _, full := range []string{okToken, `{"access_token":"at","expires_in":60,"expires_on":99999999999}`} {
		for _, body := range variations(f, full) {
			f.Add(body)
		}
	}
	f.Fuzz(func(t *testing.T, body string) {
		before := time.Now()
		tok, err := parseMSIResponse(body)
		checkMSIToken(t, body, tok, err, before)
	})
}

// checkMSIToken fails unless parseMSIResponse, called at before on body,
// answered tok and err as the reference reads body: an expires_on, canonical
// Unix seconds, wins over expires_in.
func checkMSIToken(t *testing.T, body string, tok *Token, err error, before time.Time) {
	t.Helper()
	want := readAnswer(body)
	on, dated := jsonMember(body, "expires_on")
	if _, canonical := canonicalEpoch(on); dated && !canonical {
		want = nil
	}
	if want == nil || err != nil {
		checkRefusal(t, body, tok, err, want)
		return
	}
	checkToken(t, body, tok, want)
	if dated {
		checkExpiry(t, on, tok.Expires, before)
		return
	}
	checkLifetime(t, body, tok.Expires, want.lifetime, before)
}

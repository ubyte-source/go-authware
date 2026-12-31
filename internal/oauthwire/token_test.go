package oauthwire

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// errInvalid is the error the token tests pass for an invalid response.
var errInvalid = errors.New("test: invalid token response")

// Durations and sizes of the token tests: a day, the nanoseconds nearest to
// 2^-12 s, the base and precision of the reference parse and the drift float64
// seconds allow.
const (
	day            = 24 * time.Hour
	nearestNanos   = 244140
	decimalBase    = 10
	floatPrecision = 128
	driftNanos     = 8
)

func TestParseExpiresIn(t *testing.T) {
	t.Parallel()
	const year = 365 * 24 * time.Hour
	cases := map[string]time.Duration{
		`"3600"`:             time.Hour,
		`86400.000244140625`: day + nearestNanos*time.Nanosecond,
		jsonNull:             0,
		`0.05`:               time.Second / 20,
		`1e-300`:             time.Nanosecond,
		`"1E-400"`:           time.Nanosecond,
		`0.00001e-400`:       time.Nanosecond,
		`31536000`:           year,
		`31536001`:           year,
		`1e300`:              year,
		`"1e400"`:            year,

		"36" + strings.Repeat("0", 62) + "e-60": time.Hour,
	}
	for raw, want := range cases {
		got, err := parseExpiresIn(raw, errInvalid)
		if err != nil || got != want {
			t.Fatalf("parseExpiresIn(%s) = %v, %v; want %v", raw, got, err, want)
		}
	}
	const refused = "test: invalid token response: expires_in is not a positive number"
	for _, raw := range []string{
		`true`, `[3600]`, `{}`, `""`, `0`, `"0"`, `-0`, `0.0`, `0e5`, `0.0E5`, `"0.000e-3"`, `-5`, `"-5"`,
		`-1e-400`, `"-1e400"`,
	} {
		got, err := parseExpiresIn(raw, errInvalid)
		if !errors.Is(err, errInvalid) || err.Error() != refused || got != 0 {
			t.Fatalf("parseExpiresIn(%s) = %v, %v; want 0 and %q", raw, got, err, refused)
		}
	}
}

// TestParseTokenResponseRejects names the token that a response lacks, or gives as
// null, and refuses a repeated member, though a nil extra ignores the others.
func TestParseTokenResponseRejects(t *testing.T) {
	t.Parallel()
	const shape, missing = "test: invalid token response", "test: invalid token response: missing access_token"
	for body, want := range map[string]string{
		`{"scope":"a"}`: missing, `{"access_token":null}`: missing,
		`{"access_token":"a","x":1,"x":2}`: shape, `{"access_token":"a","scope":"b","scope":"c"}`: shape,
	} {
		if _, err := ParseTokenResponse(body, errInvalid, nil); err == nil || err.Error() != want {
			t.Errorf("ParseTokenResponse(%s) = %v, want %q", body, err, want)
		}
	}
}

// TestParseTokenResponseCopies names the first member that is no string, and copies
// those of a good answer, so that no token holds the answer it came in.
func TestParseTokenResponseCopies(t *testing.T) {
	t.Parallel()
	const want = "test: invalid token response: token_type is not a string"
	if _, err := ParseTokenResponse(`{"token_type":1,"access_token":2}`, errInvalid, nil); err == nil ||
		err.Error() != want {
		t.Fatalf("ParseTokenResponse with two numbers = %v, want %q", err, want)
	}
	body := `{"access_token":"at","token_type":"Bearer","refresh_token":"rt"}`
	got, err := ParseTokenResponse(body, errInvalid, nil)
	if err != nil {
		t.Fatalf("ParseTokenResponse = %v, want its members", err)
	}
	start := reflect.ValueOf(body).Pointer()
	for _, s := range []string{got.AccessToken, got.TokenType, got.RefreshToken} {
		if reflect.ValueOf(s).Pointer()-start < uintptr(len(body)) {
			t.Errorf("member %q is a view of the answer, want a copy", s)
		}
	}
}

func TestParseTokenResponseExtra(t *testing.T) {
	t.Parallel()
	var extra []string
	got, err := ParseTokenResponse(`{"expires_on":"1700000000","access_token":"at","ext":null,"scope":["s"],`+
		`"id_token":true}`, errInvalid, func(name, value string) error {
		extra = append(extra, name+"="+value)
		return nil
	})
	if err != nil || got != (TokenResponse{AccessToken: "at"}) ||
		strings.Join(extra, "|") != `expires_on="1700000000"|ext=null|scope=["s"]|id_token=true` {
		t.Fatalf("ParseTokenResponse = %+v, %v with extra %q; want at and the four other members", got, err, extra)
	}
	got, err = ParseTokenResponse(`{"access_token":"at","ext":1}`, errInvalid,
		func(_, _ string) error { return errNotOAuth })
	if !errors.Is(err, errNotOAuth) || err.Error() != errNotOAuth.Error() || got != (TokenResponse{}) {
		t.Fatalf("ParseTokenResponse with a failing extra = %+v, %v; want errNotOAuth as it is", got, err)
	}
}

// referenceNumber returns the JSON number raw holds, directly or inside a
// JSON string, "" and false when it holds none.
func referenceNumber(raw json.RawMessage) (string, bool) {
	text := string(raw)
	if raw[0] == '"' && json.Unmarshal(raw, &text) != nil {
		return "", false
	}
	if text == "" || strings.TrimSpace(text) != text || !json.Valid([]byte(text)) ||
		strings.IndexByte("-0123456789", text[0]) < 0 {
		return "", false
	}
	return text, true
}

// referenceExpiresIn reads expires_in with math/big as a lifetime from a
// nanosecond to 1 year; false when it is not a positive number, which its
// digits tell, since math/big rounds the smallest ones to zero.
func referenceExpiresIn(raw json.RawMessage) (time.Duration, bool) {
	const year = 365 * 24 * time.Hour
	text, ok := referenceNumber(raw)
	mantissa, exponent, _ := strings.Cut(strings.ToLower(text), "e")
	if !ok || mantissa[0] == '-' || strings.Trim(mantissa, "0.") == "" {
		return 0, false
	}
	secs, _, err := big.ParseFloat(text, decimalBase, floatPrecision, big.ToNearestEven)
	switch {
	case err != nil && strings.HasPrefix(exponent, "-"):
		return time.Nanosecond, true
	case err != nil || secs.Cmp(big.NewFloat(year.Seconds())) >= 0:
		return year, true
	}
	ns, _ := secs.Mul(secs, big.NewFloat(float64(time.Second))).Int64()
	return max(time.Duration(ns), time.Nanosecond), true
}

// referenceTokenResponse decodes the members of the valid JSON object body with
// encoding/json; false, with the refresh token alone, when one does not have its type
// or there is no access token.
func referenceTokenResponse(body string) (TokenResponse, bool) {
	var members map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &members) != nil {
		return TokenResponse{}, false
	}
	r, valid := TokenResponse{}, true
	for name, dst := range map[string]*string{
		"access_token": &r.AccessToken, "token_type": &r.TokenType, "refresh_token": &r.RefreshToken,
	} {
		if raw, ok := members[name]; ok && json.Unmarshal(raw, dst) != nil {
			valid = false
		}
	}
	if raw, ok := members["expires_in"]; ok && string(raw) != jsonNull {
		d, positive := referenceExpiresIn(raw)
		r.ExpiresIn, valid = d, valid && positive
	}
	if !valid || r.AccessToken == "" {
		return TokenResponse{RefreshToken: r.RefreshToken}, false
	}
	return r, true
}

func FuzzParseTokenResponse(f *testing.F) {
	const nesting = 32
	for _, s := range []string{
		`{"access_token":"at","token_type":"Bearer","expires_in":3600,"scope":"a b"}`,
		`{"access_token":"at","expires_in":"1e3"}`, `{"access_token":"at","expires_in":-1e400}`,
		`{"access_token":"at","expires_in":1e999999999999}`, `{"access_token":"at","expires_in":0.1}`,
		`{"access_token":"at","expires_in":1e-700000000}`, `{"access_token":"at","expires_in":1e-999999999999}`,
		`{"access_token":"at","expires_in":"86400.000244140625"}`,
		`{"access_token":"at","expires_in":" 5"}`, `{"access_token":"a\u0074","id_token":null}`,
		`{"access_token":""}`, `{"access_token":"a","access_token":"b"}`, `{"scope":7}`, `[]`,
		"{\n\"access_token\": \"at\",\n\"expires_in\": \"soon\"}", `{"access_token":"at","expires_in":"soon"}`,
		"{\n\"access_token\": \"at\",\n\"x\": tru\n}\n", "{\n\"access_token\": \"at\",\n\"scope\": \"a\"\n}\n",
		`{"access_token":"at","x":1,"x":2}`, `{"access_token":"at"}{"access_token":"b"}`, `"at"`,
		`{"access_token":"at","x":tru}`, `{"access_token":"at","x":[1,,2]}`, `{"access_token":"at",`,
		`{"access_token":"at","x":{"k":1,"k":2}}`, `{"access_token":"at","x":[{"k":{}},{"k":{"k":1}}]}`,
		` {"access\u005ftoken":"at","refresh_token":"rt"} `, `{"access_token":"at","token_type":1}`,
		`{"access_token":"at","refresh_token":null,"expires_in":null}`, `{"token_type":"Bearer"}`,
		`{"access_token":"at","refresh_token":{}}`, `{"access_token":42}`, `{"access_token":null}`, "",
		`{"access_token":"at"`, `{"access_token":"at",}`, `{"access_token":"at"} x`, `[{"access_token":"at"}]`,
		`{"access_token":"at","x":` + strings.Repeat("[", nesting) + strings.Repeat("]", nesting) + `}`,
		`{"access_token":"at","a":"3600","b":3600,"c":"36\u0030\u0030","d":"-1.5E3","e":1e3,"f":-0,"g":"","h":null}`,
		`{"access_token":"at","a":"\ud800"}`, `{"access_token":"at","a":" 5","b":"5 ","c":"0x10","d":true,"e":"\"5\""}`,
		`{"access_token":"at","a":"+5","b":"01","c":"1.","d":"5s","e":"Inf","f":"NaN","g":"-","h":[3600],"i":"null"}`,
		`{"access_token":` + oddJSON + `/","token_type":` + oddJSON + `=","refresh_token":` + oddJSON + `/"}`,
		`{"access_token":` + oddJSON + `=","token_type":` + oddJSON + `/","refresh_token":` + oddJSON + `="}`,
	} {
		f.Add(s)
	}
	const full = `{"access_token":"at","token_type":"Bearer","expires_in":60,"refresh_token":"rt"}`
	for _, body := range variations(f, full) {
		f.Add(body)
	}
	f.Fuzz(checkParseTokenResponse)
}

// checkParseTokenResponse fails unless ParseTokenResponse, and NumberText on the other
// members, agree with their references on body.
func checkParseTokenResponse(t *testing.T, body string) {
	var extra []string
	got, err := ParseTokenResponse(body, errInvalid, func(name, value string) error {
		extra = append(extra, name)
		want, _ := referenceNumber(json.RawMessage(value))
		if number := NumberText(value); number != want {
			t.Errorf("NumberText(%s) = %q, want %q", value, number, want)
		}
		return nil
	})
	want, ok := TokenResponse{}, false
	if strictObject(body) {
		want, ok = referenceTokenResponse(body)
	}
	if err != nil {
		if !errors.Is(err, errInvalid) || got != want || ok {
			t.Fatalf("ParseTokenResponse(%q) = %+v, %v; want %+v", body, got, err, want)
		}
		return
	}
	// float64 carries the seconds to within a few nanoseconds.
	drift := (got.ExpiresIn - want.ExpiresIn).Abs()
	want.ExpiresIn = got.ExpiresIn
	if !ok || got != want || drift > driftNanos {
		t.Fatalf("ParseTokenResponse(%q) = %+v, want %+v (%v, drift %v)", body, got, want, ok, drift)
	}
	checkExtra(t, body, extra)
}

// checkExtra fails unless extra, sorted in place, lists the members of body
// that a token response does not define.
func checkExtra(t *testing.T, body string, extra []string) {
	t.Helper()
	slices.Sort(extra)
	if want := referenceExtra(body); !slices.Equal(extra, want) {
		t.Fatalf("ParseTokenResponse(%q) handed %q to extra, want %q", body, extra, want)
	}
}

// referenceExtra lists, sorted, the member names of the valid JSON object
// body that a token response does not define.
func referenceExtra(body string) []string {
	var members map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &members) != nil {
		return nil
	}
	var names []string
	for name := range members {
		switch name {
		case "access_token", "token_type", "refresh_token", "expires_in":
		default:
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// TestNewTokenRequest builds a POST of the form, sent whole each time it is sent, and
// leaves the endpoint and the form of the caller as they are.
func TestNewTokenRequest(t *testing.T) {
	t.Parallel()
	const payload = "client_id=A+b&client_id=c&grant_type=refresh_token&id_token=t&resource=api%3A%2F%2Fapp%2F&scope=a"
	endpoint, form := tokenURL(), url.Values{ParamGrantType: {GrantRefreshToken}, ParamClientID: {"A b", "c"},
		ParamResource: {"api://app/"}, ParamScope: {"a"}, ParamIDToken: {"t"}}
	endpoint.RawQuery = "p=1"
	target := *endpoint
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := NewTokenRequest(ctx, endpoint, form)
	want := &http.Request{Method: http.MethodPost, URL: &target, ContentLength: int64(len(payload)),
		Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}}}
	got := &http.Request{Method: req.Method, URL: req.URL, ContentLength: req.ContentLength, Header: req.Header,
		Host: req.Host}
	if !reflect.DeepEqual(got, want) || req.URL == endpoint || *endpoint != target || req.Context() != ctx ||
		len(form) != 5 {
		t.Fatalf("NewTokenRequest = %+v, want %+v to a copy of the endpoint", got, want)
	}
	first, errFirst := req.GetBody()
	second, errSecond := req.GetBody()
	if errFirst != nil || errSecond != nil {
		t.Fatalf("GetBody = %v, then %v, want the body again", errFirst, errSecond)
	}
	sent, err := io.ReadAll(io.MultiReader(req.Body, first, second))
	if err != nil || string(sent) != strings.Repeat(payload, 3) {
		t.Fatalf("body and its two copies = %q, %v, want %s each", sent, err, payload)
	}
}

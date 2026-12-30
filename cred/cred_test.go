package cred

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// TestTokenApply sets the header of a token and of its shared copy, on a request with
// a header map and on one without.
func TestTokenApply(t *testing.T) {
	tests := []struct {
		tok        *Token
		header     string
		wantHeader string
	}{
		{&Token{Value: secret.New(testPayload)}, authorization, "Bearer " + testPayload},
		{&Token{Value: secret.New(testPayload), Type: dpop, Header: "x-auth"}, "X-Auth", dpopHeader},
		{&Token{Value: secret.New(oddValue + "/"), Type: "bearer"}, authorization, "bearer " + oddValue + "/"},
		{&Token{Value: secret.New(testPayload), Bare: true}, authorization, testPayload},
	}
	for _, tt := range tests {
		for _, tok := range []*Token{tt.tok, tt.tok.shared()} {
			r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
			tok.Apply(r)
			bare := &http.Request{Method: http.MethodGet, URL: r.URL}
			tok.Apply(bare)
			if got, gotBare := r.Header.Get(tt.header), bare.Header.Get(tt.header); got != tt.wantHeader ||
				gotBare != tt.wantHeader {
				t.Errorf("%s = %q, and %q without a header map; want %q", tt.header, got, gotBare, tt.wantHeader)
			}
		}
	}
}

// TestTokenSharedCopy applies, from a copy of a shared token, edited or not,
// the header value and name of the copy.
func TestTokenSharedCopy(t *testing.T) {
	shared := (&Token{Value: secret.New(testPayload), Type: dpop, Header: "x-api-key"}).shared()
	for name, edit := range map[string]func(*Token){
		"none":      func(*Token) {},
		"value":     func(c *Token) { c.Value = secret.New("xyz") },
		"type":      func(c *Token) { c.Type = "Toke" },
		"separator": func(c *Token) { c.Type, c.Value = "DPo", secret.New(" "+testPayload) },
		"header":    func(c *Token) { c.Header = "x-other" },
	} {
		c := *shared
		edit(&c)
		r := &http.Request{}
		c.Apply(r)
		key, want := http.CanonicalHeaderKey(c.Header), c.Type+" "+c.Value.Reveal()
		if got := r.Header[key]; len(r.Header) != 1 || len(got) != 1 || got[0] != want {
			t.Errorf("Apply after a %s edit set %q, want %s: %q: a stale rendering is ignored", name, r.Header, key,
				want)
		}
	}
}

// TestTokenApplyAllocs renders the header value of a fixed token on each
// call and reuses the value and the canonical name of a shared token, whatever
// the case of its Header; the header slice is allocated.
func TestTokenApplyAllocs(t *testing.T) {
	plain := &Token{Value: secret.New(strings.Repeat("a", longToken))}
	lower := &Token{Value: plain.Value, Header: "x-api-key"}
	want := "Bearer " + plain.Value.Reveal()
	for _, tc := range []struct {
		tok    *Token
		header string
		allocs float64
	}{{plain, authorization, 2}, {plain.shared(), authorization, 1}, {lower.shared(), "X-Api-Key", 1}} {
		r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
		assertAllocs(t, tc.allocs, func() { tc.tok.Apply(r) })
		if got := r.Header[tc.header]; len(got) != 1 || got[0] != want {
			t.Fatalf("Apply set %s to %.20q, want Bearer and the token", tc.header, got)
		}
	}
}

// TestTokenApplyCompanions sets every header of a session, one allocation each, on a
// request without a header map too.
func TestTokenApplyCompanions(t *testing.T) {
	csrf := &Token{Value: secret.New("c2"), Header: "x-csrf-token", Bare: true}
	tok := &Token{Value: secret.New("sid=s1"), Header: "cookie", Bare: true, companions: []*Token{csrf.shared()}}
	want := http.Header{"Cookie": {"sid=s1"}, "X-Csrf-Token": {"c2"}}
	shared := tok.shared()
	for _, apply := range []*Token{tok, shared} {
		r := &http.Request{}
		apply.Apply(r)
		if !reflect.DeepEqual(r.Header, want) {
			t.Fatalf("Apply set %v, want %v", r.Header, want)
		}
	}
	r := &http.Request{Header: http.Header{}}
	assertAllocs(t, 2, func() { shared.Apply(r) })
}

// TestTokenSign signs with one token, checks it and logs it from several goroutines at
// once, as those a TokenSource gives it to may.
func TestTokenSign(t *testing.T) {
	tok := &Token{Value: secret.New("k"), Type: "Token", Header: customHeader}
	var s Signer = tok
	atOnce(func() {
		r := &http.Request{}
		if err := errors.Join(tok.Validate(), s.Sign(t.Context(), r)); err != nil ||
			r.Header.Get(customHeader) != "Token k" || tok.LogValue().Kind() != slog.KindGroup {
			t.Errorf("Sign() = %v, %s %q, logged %v, want Token k and a group", err, customHeader,
				r.Header.Get(customHeader), tok.LogValue())
		}
	})
}

func TestTokenValidate(t *testing.T) {
	ok := []*Token{
		{Value: secret.New(testPayload)},
		{Value: secret.New("a b\tc"), Type: "Token", Header: customHeader},
		{Value: secret.New("a b"), Header: customHeader, Bare: true},
	}
	for _, tok := range ok {
		was := *tok
		if err := tok.Validate(); err != nil || !reflect.DeepEqual(*tok, was) {
			t.Errorf("Validate(%+v) = %v leaving %+v, want nil and the token as it was", was, err, tok)
		}
	}
	bad := []struct {
		tok  *Token
		want string
	}{
		{&Token{Value: secret.New(testPayload), Type: spacedScheme}, `token type "Be arer" is not a valid scheme`},
		{&Token{Value: secret.New(testPayload), Type: "Bearer", Bare: true},
			`token type "Bearer" is set on a bare token`},
		{&Token{}, "token value is empty or not a valid header value"},
		{nil, "nil token"},
	}
	for _, tc := range bad {
		if err := tc.tok.Validate(); !errors.Is(err, ErrInvalidConfig) ||
			err.Error() != "cred: invalid config: "+tc.want {
			t.Errorf("Validate(%+v) = %v, want ErrInvalidConfig: %s", tc.tok, err, tc.want)
		}
	}
}

// TestTokenValidateUnsentHeader refuses the headers that net/http leaves out of a
// request when its Header holds them.
func TestTokenValidateUnsentHeader(t *testing.T) {
	for _, name := range []string{"host", "Content-Length", "transfer-encoding", "Trailer", "X Key"} {
		r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
		r.Header[http.CanonicalHeaderKey(name)] = []string{testPayload}
		var sent strings.Builder
		if err := r.Write(&sent); err != nil || strings.Contains(sent.String(), testPayload) {
			t.Fatalf("Write of a request with the header %s = %v, sent %q, want it left out", name, err, sent.String())
		}
		err := (&Token{Value: secret.New(testPayload), Header: name}).Validate()
		if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "token header") {
			t.Errorf("Validate() of a token in %s = %v, want ErrInvalidConfig", name, err)
		}
	}
}

// TestTokenValidateJoined reports every problem of a token at once, without
// its value.
func TestTokenValidateJoined(t *testing.T) {
	err := (&Token{Value: secret.New("s3cr3t\n"), Header: "X Key", Type: spacedScheme, Bare: true}).Validate()
	const want = `cred: invalid config: token header "X Key" is not a header name a request can set` + newline +
		`cred: invalid config: token type "Be arer" is set on a bare token` + newline +
		`cred: invalid config: token type "Be arer" is not a valid scheme` + newline +
		`cred: invalid config: token value is empty or not a valid header value`
	if !eachInvalid(err) || err.Error() != want {
		t.Fatalf("err = %q, want %q", err, want)
	}
}

// TestTokenSharedHidesTheCredential prints a shared token, whose header value is
// rendered, without its credential.
func TestTokenSharedHidesTheCredential(t *testing.T) {
	tok := (&Token{Value: secret.New("s3cr3t-token"), Type: dpop}).shared()
	if out := fmt.Sprintf("%v %+v %#v %v", tok, tok, tok, *tok); strings.Contains(out, "s3cr3t") {
		t.Fatalf("fmt output = %s, want no s3cr3t", out)
	}
}

func TestTokenLogValue(t *testing.T) {
	exp, err := time.Parse(time.RFC3339, "2030-01-02T03:04:05Z")
	if err != nil {
		t.Fatalf("Parse(expiry) = %v, want nil", err)
	}
	tok := &Token{Value: secret.New("s3cr3t-token"), Type: "Bearer", Expires: exp}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).LogAttrs(t.Context(), slog.LevelInfo, "m", slog.Any("tok", tok))
	if out := buf.String(); !strings.Contains(out, `"tok":{"type":"Bearer","expires":"2030-01-02T03:04:05Z"}`) {
		t.Fatalf("log record = %s, want the type and expiry alone", out)
	}
}

func TestTokenSourceFunc(t *testing.T) {
	want := &Token{Value: secret.New("x")}
	got, err := TokenSourceFunc(func(ctx context.Context) (*Token, error) {
		if ctx != t.Context() {
			t.Errorf("context = %v, want the one of the call", ctx)
		}
		return want, nil
	}).Token(t.Context())
	if err != nil || got != want {
		t.Fatalf("Token = %v, %v, want %v", got, err, want)
	}
}

func TestSignerFunc(t *testing.T) {
	want := &http.Request{}
	err := SignerFunc(func(ctx context.Context, r *http.Request) error {
		if ctx != t.Context() || r != want {
			t.Errorf("called with %v and %v, want the context and the request of the call", ctx, r)
		}
		return errSource
	}).Sign(t.Context(), want)
	if !errors.Is(err, errSource) {
		t.Fatalf("Sign = %v, want the error of the function", err)
	}
}

// TestAsSigner asks the source for a token under the context Sign gets and applies it,
// creating the header map of the request.
func TestAsSigner(t *testing.T) {
	src := TokenSourceFunc(func(ctx context.Context) (*Token, error) {
		if !isMarked(ctx) {
			return nil, errSource
		}
		return &Token{Value: secret.New(seq1)}, nil
	})
	r := &http.Request{}
	if err := AsSigner(src).Sign(markedContext(t), r); err != nil || r.Header.Get(authorization) != bearerSeq1 {
		t.Fatalf("Sign = %v with %q, want nil and %s", err, r.Header.Get(authorization), bearerSeq1)
	}
}

// TestAsSignerAllocs signs with a cached token: the header value comes
// rendered from the cache, and the header slice is the one allocation.
func TestAsSignerAllocs(t *testing.T) {
	c, err := NewCachedSource(&sequence{ttl: time.Hour})
	if err != nil {
		t.Fatalf(wantCache, err)
	}
	s := AsSigner(c)
	r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
	assertAllocs(t, 1, func() {
		if err := s.Sign(t.Context(), r); err != nil || r.Header.Get(authorization) != bearerSeq1 {
			t.Fatalf("Sign = %v with %q, want nil and %s", err, r.Header.Get(authorization), bearerSeq1)
		}
	})
}

func BenchmarkAsSigner(b *testing.B) {
	c, err := NewCachedSource(&sequence{ttl: time.Hour})
	if err != nil {
		b.Fatalf(wantCache, err)
	}
	s := AsSigner(c)
	r := newReq(b, http.MethodGet, testAPIURL, http.NoBody)
	if err := s.Sign(b.Context(), r); err != nil || r.Header.Get(authorization) != bearerSeq1 {
		b.Fatalf("Sign = %v with %q, want nil and %s", err, r.Header.Get(authorization), bearerSeq1)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		own := r.Clone(r.Context())
		for pb.Next() {
			if err := s.Sign(own.Context(), own); err != nil {
				b.Errorf("Sign = %v, want nil", err)
				return
			}
		}
	})
}

func TestAsSignerErrors(t *testing.T) {
	for _, tc := range []struct {
		src  TokenSource
		want error
		text string
	}{
		{tokenWithError(errSource), errSource, "test: source failed"},
		{nilSource{}, ErrNoToken, "cred: source returned no token"},
		{tokenWithError(ErrRotationNotSaved), ErrRotationNotSaved, "cred: rotated refresh token not saved"},
		{tokenWithError(errors.Join(context.Canceled, context.DeadlineExceeded)), context.Canceled,
			"context canceled\ncontext deadline exceeded"},
	} {
		r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
		err := AsSigner(tc.src).Sign(t.Context(), r)
		if err == nil || !errors.Is(err, ErrCredential) || !errors.Is(err, tc.want) ||
			!strings.HasSuffix(err.Error(), tc.text) || r.Header.Get(authorization) != "" {
			t.Errorf("Sign = %v, Authorization %q; want ErrCredential wrapping %q and no header", err,
				r.Header.Get(authorization), tc.text)
		}
	}
}

func TestCredentialError(t *testing.T) {
	err := credentialError(credentialError(io.EOF))
	if !errors.Is(err, ErrCredential) || err.Error() != "cred: credential unavailable: EOF" {
		t.Fatalf("credentialError(wrapped) = %v, want ErrCredential once, then io.EOF", err)
	}
}

func BenchmarkTokenApply(b *testing.B) {
	jwt := strings.Repeat("a", longToken)
	tok := &Token{Value: secret.New(jwt)}
	r := newReq(b, http.MethodGet, testAPIURL, http.NoBody)
	tok.Apply(r)
	if got := r.Header.Get(authorization); got != "Bearer "+jwt {
		b.Fatalf("Authorization = %.20q, want Bearer and the 1.5 KiB token", got)
	}
	b.ReportAllocs()
	for b.Loop() {
		tok.Apply(r)
	}
}

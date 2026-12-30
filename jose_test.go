package authware

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The coordinate sizes of the curves.
const (
	p256Bytes = 32
	p384Bytes = 48
	p521Bytes = 66
)

func TestKeyKindZeroFitsNoKey(t *testing.T) {
	for _, key := range []verificationKey{&rsaKey{}, &ecKey{}, &edKey{}, &hmacKey{}} {
		if key.fits(algorithm{}) {
			t.Errorf("%T fits the zero algorithm, want no key to", key)
		}
	}
}

func TestLookupAlgorithm(t *testing.T) {
	names := make([]string, 0, len(acceptedAlgs()))
	for _, want := range []algorithm{
		{name: algRS256, kind: kindRSA, hash: crypto.SHA256},
		{name: algRS384, kind: kindRSA, hash: crypto.SHA384},
		{name: algRS512, kind: kindRSA, hash: crypto.SHA512},
		{name: algPS256, kind: kindRSA, hash: crypto.SHA256, pss: true},
		{name: algPS384, kind: kindRSA, hash: crypto.SHA384, pss: true},
		{name: algPS512, kind: kindRSA, hash: crypto.SHA512, pss: true},
		{name: algES256, kind: kindEC, curve: crvP256, size: p256Bytes, hash: crypto.SHA256},
		{name: algES384, kind: kindEC, curve: crvP384, size: p384Bytes, hash: crypto.SHA384},
		{name: algES512, kind: kindEC, curve: crvP521, size: p521Bytes, hash: crypto.SHA512},
		{name: algEdDSA, kind: kindOKP, curve: crvEd25519},
		{name: algHS256, kind: kindOct, hash: crypto.SHA256},
		{name: algHS384, kind: kindOct, hash: crypto.SHA384},
		{name: algHS512, kind: kindOct, hash: crypto.SHA512},
	} {
		if got, ok := lookupAlgorithm(want.name); !ok || got != want {
			t.Errorf("lookupAlgorithm(%q) = %+v, %v; want %+v", want.name, got, ok, want)
		}
		names = append(names, want.name)
	}
	if !slices.Equal(names, acceptedAlgs()) {
		t.Errorf("names of the algorithms = %q, want %q", names, acceptedAlgs())
	}
	for _, name := range []string{"hs256", "HS256 ", "RSA-OAEP", crvEd25519, "ES256K"} {
		if got, ok := lookupAlgorithm(name); ok || got != (algorithm{}) {
			t.Errorf("lookupAlgorithm(%q) = %+v, %v, want no algorithm", name, got, ok)
		}
	}
}

const hs256Header = `{"alg":"HS256"}`

func TestParseJWS(t *testing.T) {
	head, sig := segment(hs256Header), segment(strings.Repeat("s", p256Bytes))
	fill := func(size int) string {
		return head + jwsSeparator + strings.Repeat("A", size-len(head)-len(sig)-2) + jwsSeparator + sig
	}
	const (
		segments = "malformed token: not three segments"
		header   = "malformed token: header is not base64url"
		payload  = "malformed token: payload is not base64url"
		last     = "malformed token: signature is not base64url"
	)
	tests := []struct {
		name  string
		token string
		want  string
	}{
		{"max size", fill(tokenLimit), ""},
		{"over max size", strings.Repeat("A", tokenLimit+1), "token too large"},
		{"one dot", head + jwsSeparator + segment(emptyObject), segments},
		{"padding", head + jwsSeparator + segment(emptyObject) + jwsSeparator + sig + "=", last},
		{"final space", head + jwsSeparator + segment(emptyObject) + jwsSeparator + sig + " ", last},
		{"payload padding bits", head + ".AB." + sig, payload},
		{"header padding", "e30=." + segment(emptyObject) + jwsSeparator + sig, header},
		{"empty header", "e30.e30.", "malformed token: no alg"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := parseJWS(tc.token, new([]byte))
			if err == nil && tc.want == "" {
				checkSegments(t, &tok, tc.token)
				return
			}
			if err == nil || err.Error() != tc.want || !reflect.ValueOf(tok).IsZero() {
				t.Fatalf("parseJWS = %+v, %v, want the zero token and %q", tok, err, tc.want)
			}
			class, _, _ := strings.Cut(tc.want, ": ")
			if got := (&oauthAuthenticator{}).tokenFailure(err).msg; got != class {
				t.Fatalf("parseJWS = %v, which the client reads as %q, want %q", err, got, class)
			}
		})
	}
}

// checkSegments fails t unless tok holds the decoded segments of raw, an HS256
// token.
func checkSegments(t *testing.T, tok *jws, raw string) {
	t.Helper()
	parts := strings.Split(raw, jwsSeparator)
	payload, perr := base64.RawURLEncoding.DecodeString(parts[1])
	signature, serr := base64.RawURLEncoding.DecodeString(parts[2])
	if perr != nil || serr != nil || string(tok.signingInput) != parts[0]+jwsSeparator+parts[1] ||
		tok.claims != string(payload) || !bytes.Equal(tok.signature, signature) || tok.header.alg.name != algHS256 {
		t.Fatalf("parseJWS = %+v, want the decoded segments of %q", tok, raw)
	}
}

// TestParseJWSBuffer decodes a token into a buffer with room for its input and segments
// alone: it grows, they and the scratch sit back to back in its array, and the claims
// are a copy.
func TestParseJWSBuffer(t *testing.T) {
	payload := mustJSON(t, testClaims())
	raw := signRaw(t, algHS256, []byte(testLongSecret), hs256Header, payload)
	buf := make([]byte, 0, strings.LastIndexByte(raw, '.')+len(raw))
	tok, err := parseJWS(raw, &buf)
	if err != nil {
		t.Fatalf("parseJWS = %v, want a token", err)
	}
	whole, at := buf[:cap(buf)], len(tok.signingInput)+len(hs256Header)+len(payload)
	if &tok.signingInput[0] != &whole[0] || &tok.signature[0] != &whole[at] {
		t.Fatalf("parseJWS = %+v, want the input and the segments back to back in the buffer", tok)
	}
	if room := tok.scratch(); len(room) != 0 || cap(room) < verifyScratch ||
		&room[:1][0] != &whole[at+len(tok.signature)] {
		t.Fatalf("scratch = %d of %d bytes, want empty room of %d after the signature", len(room), cap(room),
			verifyScratch)
	}
	whole[at-1] ^= 1
	if tok.claims != payload {
		t.Fatalf("claims after the buffer changed = %q, want the copy %q", tok.claims, payload)
	}
}

func TestParseHeader(t *testing.T) {
	tests := []struct {
		header     string
		want       error
		kid        string
		accessType bool
	}{
		{`{"alg":"RS256","kid":"k` + escape('\u00e9') + `"}`, nil, "k\u00e9", false},
		{`{"alg":"ES256","typ":"jwt"}`, nil, "", false},
		{`{"alg":"ES256","typ":"AT+JWT"}`, nil, "", true},
		{`{"alg":"HS256","jku":"https://evil.example","x5u":"x","jwk":{},"x5c":[],"b64":false,"cty":"JWT"}`, nil, "",
			false},
		{`{"alg":"ES256","typ":"Application/JWT"}`, nil, "", false},
		{`{"alg":"ES256","typ":"logout+jwt"}`, errTokenType, "", false},
		{`{"alg":"ES256","typ":"at+jwt;x=1"}`, errTokenType, "", false},
		{`{"alg":"ES256","typ":"application/xat+jwt"}`, errTokenType, "", false},
		{`{"alg":"ES256","typ":"application/jose"}`, errTokenType, "", false},
		{`{"alg":"HS256"}x`, errHeaderShape, "", false},
	}
	for _, tc := range tests {
		h, err := parseHeader(tc.header)
		switch text := headerRefusal(tc.want); {
		case !errors.Is(err, tc.want):
			t.Errorf("parseHeader(%s) = %v, want %v", tc.header, err, tc.want)
		case err != nil && (h != (joseHeader{}) || tokenText(err) != text):
			t.Errorf("parseHeader(%s) = %+v, %v, want the zero header and a refusal the client reads as %q", tc.header,
				h, err, text)
		case err == nil && (h.kid != tc.kid || h.accessType != tc.accessType):
			t.Errorf("parseHeader(%s) = %+v, want kid %q and access type %v", tc.header, h, tc.kid, tc.accessType)
		}
	}
}

// headerRefusal returns what the client reads when parseHeader fails with err.
func headerRefusal(err error) string {
	if errors.Is(err, errTokenType) || errors.Is(err, errCriticalHeader) {
		return err.Error()
	}
	return "malformed token"
}

// TestParseHeaderQuotesWhatItRefuses names an alg or a typ that a token made up in the
// refusal, which a log may hold, without the line break in it.
func TestParseHeaderQuotesWhatItRefuses(t *testing.T) {
	for header, want := range map[string]string{
		`{"alg":"none\nx"}`:             `unsupported JWT algorithm: "none\nx"`,
		`{"alg":"ES256","typ":"JWT\n"}`: `invalid JWT typ header: "JWT\n"`,
		`{"kid":"k"}`:                   "malformed token: no alg",
		`{"alg":5}`:                     "malformed token: alg is not a string",
		`{"alg":"HS256","kid":7}`:       "malformed token: kid is not a string",
		`{"alg":"HS256","typ":1}`:       "malformed token: typ is not a string",
	} {
		if _, err := parseHeader(header); err == nil || err.Error() != want {
			t.Errorf("parseHeader(%s) = %v, want %s", header, err, want)
		}
	}
}

func TestJOSEHeaderSetTypeAllocs(t *testing.T) {
	var h joseHeader
	assertAllocs(t, 0, func() {
		if err := h.setType(`"Application/AT+JWT"`); err != nil || !h.accessType {
			t.Fatalf("setType(Application/AT+JWT) = %v with access type %v, want nil and true", err, h.accessType)
		}
	})
}

// FuzzParseHeader checks every decoded header against referenceHeader: the
// alg, kid and access type of a header it accepts, else its refusal class.
func FuzzParseHeader(f *testing.F) {
	for _, s := range []string{
		`{"alg":"HS256"}`, `{"alg":"RS256","kid":"a","typ":"at+jwt"}`, `{"alg":"ES256","crit":[]}`,
		`{"alg":"EdDSA","typ":"JWT","x5u":"u"}`, `{"alg":"PS512","kid":"😀"}`, `{"typ":"x","alg":"HS256"}`,
		`{"crit":1,"alg":` + "\xff}", `{"alg":"none"}`, `{"alg":"ES256","typ":"applİcation/jwt"}`,
		`{"alg":"HS256","x":{"a":1,"a":1}}`, `{"alg":"HS256","x":1e400,"y":[{"a":-1E+999}]}`,
		`{"alg":"HS256","alg":"HS256"}`, `{"alg":"HS256"`, `{"alg":"HS256","kid":"` + "\xff" + `"}`,
		`{"alg":"HSxx6"}`, `{"alg":"HS256","crit":"x"}`, `{"alg":"HS256","crit":{}}`,
	} {
		f.Add([]byte(s))
	}
	for _, header := range []string{`{"alg":"HS256","kid":"a","typ":"at+jwt"}`, `{"alg":"HS256","crit":["b64"]}`} {
		for _, doc := range variations(f, header) {
			f.Add([]byte(doc))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := parseHeader(string(data))
		want, wantErr := referenceHeader(string(data))
		got := referenceJOSE{algName: h.alg.name, kid: h.kid, accessType: h.accessType}
		if !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) || got != want {
			t.Fatalf("parseHeader(%q) = %+v, %v; want %+v, %v", data, got, err, want, wantErr)
		}
	})
}

// FuzzParseJWS checks every token against referenceJWS: the strict
// base64url segments and the header of a token it accepts, else its refusal
// class.
func FuzzParseJWS(f *testing.F) {
	f.Add(segment(`{"alg":"HS256"}`) + jwsSeparator + segment(`{}`) + jwsSeparator + segment("sig"))
	f.Add("a.b.c")
	f.Add(segment(`{"alg":"EdDSA"}`) + "..")
	f.Add(segment(`{"alg":"HS256","crit":[]}`) + ".e30.AB")
	f.Add(segment(`{"alg":"HS256","typ":"x"}`) + ".e30=.")
	for _, token := range spoiled(segment(`{"alg":"HS256" }`) + ".e30.AA") {
		f.Add(token)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tok, err := parseJWS(raw, new([]byte))
		want, wantErr := referenceJWS(raw)
		got := referenceToken{
			jose:   referenceJOSE{algName: tok.header.alg.name, kid: tok.header.kid, accessType: tok.header.accessType},
			claims: tok.claims, sigText: string(tok.signature), signedAs: string(tok.signingInput),
		}
		if !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) || got != want {
			t.Fatalf("parseJWS(%q) = %+v, %v; want %+v, %v", raw, got, err, want, wantErr)
		}
	})
}

// spoiled returns token with, in each of its three segments at a time, a line break
// after its last letter, and with that letter the next of the alphabet, which sets a
// bit that no byte takes.
func spoiled(token string) []string {
	var out []string
	segments := strings.Split(token, jwsSeparator)
	for i, s := range segments {
		last := len(s) - 1
		for _, end := range []string{s[last:] + "\n", string(s[last] + 1)} {
			changed := slices.Clone(segments)
			changed[i] = s[:last] + end
			out = append(out, strings.Join(changed, jwsSeparator))
		}
	}
	return out
}

func BenchmarkLookupAlgorithm(b *testing.B) {
	if a, ok := lookupAlgorithm(algHS512); !ok || a.name != algHS512 {
		b.Fatalf("lookupAlgorithm(%q) = %+v, %v, want %s", algHS512, a, ok, algHS512)
	}
	b.ReportAllocs()
	for b.Loop() {
		lookupAlgorithm(algHS512)
	}
}

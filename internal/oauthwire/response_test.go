package oauthwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ubyte-source/go-jsonfast"
)

// writeErrorAllocs is what WriteError and its recorder allocate, the buffer back in the
// pool.
const writeErrorAllocs = 11

// headerContentType names the type of an answer.
const headerContentType = "Content-Type"

// stale returns a recorder whose header holds a value under each of names, which an
// answer must replace.
func stale(names ...string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	for _, name := range names {
		rec.Header().Set(name, "stale")
	}
	return rec
}

func TestWriteError(t *testing.T) {
	rec := stale(headerContentType, "Cache-Control", "Pragma")
	WriteError(rec, http.StatusUnauthorized, CodeTemporarilyUnavailable, `bad "redirect_uri"`)
	const body = `{"error":"temporarily_unavailable","error_description":"bad \"redirect_uri\""}`
	want := http.Header{headerContentType: {"application/json"}, "Cache-Control": {"no-store"}, "Pragma": {"no-cache"}}
	if h := sentHeader(t, rec); rec.Code != http.StatusUnauthorized || rec.Body.String() != body ||
		!reflect.DeepEqual(h, want) {
		t.Fatalf("WriteError = %d %v %s, want 401 %v %s", rec.Code, h, rec.Body, want, body)
	}
	assertAllocs(t, writeErrorAllocs, func() {
		WriteError(httptest.NewRecorder(), http.StatusBadRequest, "invalid_request", "")
	})
}

// sentHeader returns the header that rec held when its status was written.
func sentHeader(t *testing.T, rec *httptest.ResponseRecorder) http.Header {
	t.Helper()
	sent := rec.Result()
	if err := sent.Body.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
	return sent.Header
}

// heldWriter runs meanwhile before it keeps the body it is given, and fails as one
// whose client is gone.
type heldWriter struct {
	http.ResponseWriter

	meanwhile func()
	body      string
}

func (w *heldWriter) Write(p []byte) (int, error) {
	w.meanwhile()
	w.body += string(p)
	return 0, errSend
}

// TestWriteErrorOverlapping writes an answer while another is sent: each keeps its
// code. It repeats as the race detector drops one pooled value in four.
func TestWriteErrorOverlapping(t *testing.T) {
	t.Parallel()
	for range 8 {
		inner := httptest.NewRecorder()
		outer := &heldWriter{ResponseWriter: httptest.NewRecorder()}
		outer.meanwhile = func() { WriteError(inner, http.StatusBadRequest, "inner", "") }
		WriteError(outer, http.StatusBadRequest, "outer", "")
		if got := outer.body + inner.Body.String(); got != `{"error":"outer"}{"error":"inner"}` {
			t.Fatalf("overlapping answers = %s, want the codes outer and inner", got)
		}
	}
}

// TestWriteBody sends the body as it is behind the headers set before and no other,
// over two of which WriteJSON sets its own.
func TestWriteBody(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		write func(w http.ResponseWriter, status int, body []byte)
		rec   *httptest.ResponseRecorder
		body  string
		want  http.Header
	}{
		{WriteBody, stale(headerContentType), oddText, http.Header{headerContentType: {"stale"}}},
		{WriteBody, stale("Cache-Control"), "", http.Header{"Cache-Control": {"stale"}}},
		{WriteJSON, stale(headerContentType, "Cache-Control"), ` {"a":` + oddJSON + `"} `,
			http.Header{headerContentType: {"application/json"}, "Cache-Control": {"no-store"}}},
	} {
		tc.write(tc.rec, http.StatusCreated, []byte(tc.body))
		if h := sentHeader(t, tc.rec); tc.rec.Code != http.StatusCreated || tc.rec.Body.String() != tc.body ||
			!reflect.DeepEqual(h, tc.want) {
			t.Fatalf("answer = %d %v %q, want 201 %v %q", tc.rec.Code, h, tc.rec.Body, tc.want, tc.body)
		}
	}
}

// readBack fails tb unless out is a UTF-8 JSON object that the strict readers of
// go-jsonfast accept, and returns its tokens as encoding/json reads them.
func readBack(tb testing.TB, out []byte) []json.Token {
	tb.Helper()
	number := func(raw []byte) any { return string(raw) }
	if _, err := jsonfast.DecodeValue(out, jsonfast.MaxDepth, number); err != nil || !utf8.Valid(out) {
		tb.Fatalf("DecodeValue(%q) = %v, want nil for UTF-8", out, err)
	}
	if !jsonfast.ValidUTF8(out, jsonfast.MaxDepth) {
		tb.Fatalf("ValidUTF8(%q) = false, want true", out)
	}
	if err := jsonfast.IterateMembers(out, func(_, _ []byte) error { return nil }); err != nil {
		tb.Fatalf("IterateMembers(%q) = %v, want nil", out, err)
	}
	var tokens []json.Token
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return tokens
		}
		if err != nil {
			tb.Fatalf("encoding/json reading %q = %v, want its tokens", out, err)
		}
		tokens = append(tokens, token)
	}
}

// textMember returns the tokens of the member name with the string value s as a
// JSON writer encodes it: each byte of invalid UTF-8 is the replacement character.
func textMember(name, s string) []json.Token {
	return []json.Token{name, string([]rune(s))}
}

func object(members ...[]json.Token) []json.Token {
	return slices.Concat([]json.Token{json.Delim('{')}, slices.Concat(members...), []json.Token{json.Delim('}')})
}

// FuzzWriteError checks that a strict reader reads back any code and description:
// one object of the error and, unless it is empty, the description, as written.
func FuzzWriteError(f *testing.F) {
	for _, seed := range [][2]string{
		{"invalid_request", `bad "redirect_uri"`}, {"invalid_client", ""}, {"", ""}, {"a\xffb", "\xed\xa0\x80"},
		{"\x00\x1f\x7f", "\u2028\u2029<>&"}, {`\ud800`, "\\"}, {"error", "error_description"},
		{"", strings.Repeat("d", 1<<10)}, {oddText + "/", oddText + "="}, {oddText + "=", oddText + "/"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, code, description string) {
		rec := httptest.NewRecorder()
		WriteError(rec, http.StatusBadRequest, code, description)
		want := object(textMember(ParamError, code))
		if description != "" {
			want = object(textMember(ParamError, code), textMember(ParamErrorDescription, description))
		}
		if got := readBack(t, rec.Body.Bytes()); !slices.Equal(got, want) {
			t.Fatalf("WriteError(%q, %q) = %s, read back as %q, want %q", code, description, rec.Body, got, want)
		}
	})
}

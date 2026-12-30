package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"
)

// prefix is the text the append tests append to.
const prefix = "x"

func TestErrRejected(t *testing.T) {
	t.Parallel()
	for text, err := range map[string]error{
		"missing headers": ErrMissingHeaders, "malformed headers": ErrMalformedHeaders,
		"timestamp out of window": ErrTimestampSkew, "invalid body: body too large": errBodyOverLimit,
		"invalid host": ErrInvalidHost, "invalid signature": ErrInvalidSignature,
		"nonce already seen": ErrNonceReplayed,
	} {
		if !errors.Is(err, ErrRejected) || err.Error() != "replay: request rejected: "+text {
			t.Errorf("%v: want ErrRejected: %s", err, text)
		}
	}
	for text, err := range map[string]error{
		"key shorter than 32 bytes": ErrShortKey, "option out of range": ErrInvalidOption,
		"nil nonce store": errNilStore, "memory store capacity below 1": ErrInvalidCapacity,
	} {
		if !errors.Is(err, ErrInvalidConfig) || errors.Is(err, ErrRejected) ||
			err.Error() != "replay: invalid config: "+text {
			t.Errorf("%v: want ErrInvalidConfig alone: %s", err, text)
		}
	}
	if ErrStoreFull.Error() != "replay: memory store full" || errors.Is(ErrStoreFull, ErrRejected) {
		t.Errorf("%v: want replay: memory store full, not of ErrRejected", ErrStoreFull)
	}
}

func TestMACScratchPut(t *testing.T) {
	t.Parallel()
	var k macScratch
	const pooledCap = 4 << 10
	for size, kept := range map[int]bool{pooledCap: true, pooledCap + 1: false} {
		st := &macState{buf: make([]byte, 0, size)}
		k.put(st)
		if (cap(st.buf) == size) != kept {
			t.Errorf("put(state with a %d-byte buffer) left %d bytes, want the buffer kept %t", size, cap(st.buf), kept)
		}
	}
}

// TestHasBody decides which requests carry a body as the package comment states:
// none with a nil Body or http.NoBody, nor a server request whose ContentLength is 0.
func TestHasBody(t *testing.T) {
	t.Parallel()
	server := func(body io.Reader) *http.Request {
		return httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/p", body)
	}
	for _, tc := range []struct {
		name string
		r    *http.Request
		want bool
	}{
		{"client, nil Body", &http.Request{}, false},
		{"client, http.NoBody", &http.Request{Body: http.NoBody}, false},
		{"client, Body of unknown length", &http.Request{Body: io.NopCloser(strings.NewReader(oneByte))}, true},
		{"server, ContentLength 0", server(strings.NewReader("")), false},
		{"server, unknown length", server(iotest.OneByteReader(strings.NewReader(oneByte))), true},
	} {
		if got := hasBody(tc.r); got != tc.want {
			t.Errorf("package comment: \"a request has no body when its Body is nil or http.NoBody, or when it is "+
				"a server request, RequestURI set, whose ContentLength is 0\": %s (RequestURI %q, ContentLength %d): "+
				"hasBody = %t, want %t", tc.name, tc.r.RequestURI, tc.r.ContentLength, got, tc.want)
		}
	}
}

// TestMACStateInputDefaults builds the input of a request without a method,
// Host or body: it names GET, the URL host and the SHA-256 of an empty body.
func TestMACStateInputDefaults(t *testing.T) {
	t.Parallel()
	r := newRequest(t, http.MethodGet, "https://URL.example/", "")
	r.Method, r.Host = "", ""
	var st macState
	empty := sha256.Sum256(nil)
	if got, want := string(st.input(r, nil)), "GET\nurl.example\n/\n"+hex.EncodeToString(empty[:])+"\n"; got != want {
		t.Fatalf("input = %q, want %q", got, want)
	}
	r.Method, r.Host = http.MethodDelete, "Header.example"
	if got, want := string(st.input(r, nil)), "DELETE\nheader.example\n/\n"; !strings.HasPrefix(got, want) {
		t.Fatalf("input = %q, want it to start with %q", got, want)
	}
}

// settledHost returns the host net/http sends for host once it sends one as it
// is, writing each host it changes again, and false when it refuses one.
func settledHost(host string) (string, bool) {
	for {
		sent, ok := wireHost(host)
		if !ok || sent == host {
			return sent, ok
		}
		host = sent
	}
}

// FuzzAppendHost checks appendHost against the reference for every host, and
// against the host net/http settles on for every valid ASCII host: net/http
// sends an invalid one empty.
func FuzzAppendHost(f *testing.F) {
	for _, seed := range []string{
		"", "a.example:", "[::1]:80", "[FE80::1%en0]:80", "[a%b%c]:1", "[a%b]%c", "[]", "[%]", "[x%y", "x%y",
		"x%y]:80", "000000 ", "[\xff%\n]", "AZ@[`{\u00c4.EXAMPLE.IT",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, host string) {
		got := string(appendHost(nil, host))
		if want := referenceHost(host); got != want {
			t.Fatalf("appendHost(%q) = %q, want %q, the reference", host, got, want)
		}
		settled, ok := settledHost(host)
		nonASCII := strings.ContainsFunc(host, func(c rune) bool { return c >= utf8.RuneSelf })
		if !ok || (settled == "" && host != "") || nonASCII {
			return
		}
		if want := strings.ToLower(settled); got != want {
			t.Fatalf("appendHost(%q) = %q, want %q, the host net/http settles on lowercased", host, got, want)
		}
	})
}

// BenchmarkAppendRequestURI appends the request URI of a URL with a query, and
// the string URL.RequestURI returns for it.
func BenchmarkAppendRequestURI(b *testing.B) {
	u, err := url.Parse("https://a.example/v1/items?page=2")
	if err != nil {
		b.Fatalf("Parse = %v, want a URL", err)
	}
	want := u.RequestURI()
	dst := make([]byte, 0, len(want))
	for _, bc := range []struct {
		name      string
		appendURI func([]byte, *url.URL) []byte
	}{
		{"appendRequestURI", appendRequestURI},
		{"URL.RequestURI", func(buf []byte, target *url.URL) []byte { return append(buf, target.RequestURI()...) }},
	} {
		b.Run(bc.name, func(b *testing.B) {
			if got := string(bc.appendURI(dst[:0], u)); got != want {
				b.Fatalf("%s = %q, want %q", bc.name, got, want)
			}
			b.ReportAllocs()
			for b.Loop() {
				dst = bc.appendURI(dst[:0], u)
			}
		})
	}
}

// FuzzAppendRequestURI checks appendRequestURI against URL.RequestURI for
// every URL that parses, the form of a request target included.
func FuzzAppendRequestURI(f *testing.F) {
	for _, seed := range []string{"https://a.example", "/p?", "http:o?q", "mailto:u@h", "*", "/a%2Fb", "//h/p?x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, parse := range []func(string) (*url.URL, error){url.Parse, url.ParseRequestURI} {
			u, err := parse(raw)
			if err != nil {
				continue
			}
			if got, want := string(appendRequestURI([]byte(prefix), u)), prefix+u.RequestURI(); got != want {
				t.Fatalf("appendRequestURI(%q) = %q, want %q", raw, got, want)
			}
		}
	})
}

// BenchmarkAppendLower appends a host with upper-case letters lowercased, and
// the string strings.ToLower returns for it.
func BenchmarkAppendLower(b *testing.B) {
	const host, want = "API.Example:8443", "api.example:8443"
	dst := make([]byte, 0, len(want))
	for _, bc := range []struct {
		name  string
		lower func([]byte, string) []byte
	}{
		{"appendLower", appendLower},
		{"strings.ToLower", func(buf []byte, s string) []byte { return append(buf, strings.ToLower(s)...) }},
	} {
		b.Run(bc.name, func(b *testing.B) {
			if got := string(bc.lower(dst[:0], host)); got != want {
				b.Fatalf("%s = %q, want %q", bc.name, got, want)
			}
			b.ReportAllocs()
			for b.Loop() {
				dst = bc.lower(dst[:0], host)
			}
		})
	}
}

package netguard

import (
	"bufio"
	"bytes"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// ipv6Zone matches an IPv6 literal host around its zone, from the first "%" to
// the last "]".
var ipv6Zone = regexp.MustCompile(`(?s)^(\[[^%]*)%.*(\][^\]]*)$`)

// wireHost returns the Host a server reads from a request net/http writes for
// host, and false when net/http refuses to write it.
func wireHost(host string) (string, bool) {
	r := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: SchemeHTTP, Host: host, Path: "/"}, Host: host}
	var wire bytes.Buffer
	if r.Write(&wire) != nil {
		return "", false
	}
	got, err := http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		return "", false
	}
	return got.Host, true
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

// FuzzSplitZone checks SplitZone against ipv6Zone for every host, and against
// the host net/http settles on for every valid ASCII host: net/http sends an
// invalid one empty.
func FuzzSplitZone(f *testing.F) {
	for _, seed := range []string{
		"a.example:80", "[fe80::1%en0]:80", "[a%b%c]:1", "[a%b]%c", "[a]b%c]d", "[x", "x%y]:80", "a b", "[\xff%\n]",
		"[::1]:80", "[::1%en0", "[%]", "[]", "", "x[a%b]", "[a]%b",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, host string) {
		head, tail := SplitZone(host)
		wantHead, wantTail := host, ""
		if m := ipv6Zone.FindStringSubmatch(host); m != nil {
			wantHead, wantTail = m[1], m[2]
		}
		if head != wantHead || tail != wantTail {
			t.Fatalf("SplitZone(%q) = %q, %q; want %q, %q", host, head, tail, wantHead, wantTail)
		}
		settled, ok := settledHost(host)
		nonASCII := strings.ContainsFunc(host, func(c rune) bool { return c >= utf8.RuneSelf })
		if !ok || (settled == "" && host != "") || nonASCII {
			return
		}
		if head+tail != settled {
			t.Fatalf("SplitZone(%q) joins to %q, want %q, the host net/http settles on", host, head+tail, settled)
		}
	})
}

// hostLetter is the byte TestSentAsIs puts around each byte it tries in a host.
const hostLetter = "a"

// TestSentAsIs compares SentAsIs with what net/http sends for a host holding each
// byte, and for hosts outside ASCII, which it converts to punycode or refuses.
func TestSentAsIs(t *testing.T) {
	check := func(host string) {
		sent, ok := wireHost(host)
		if got, want := SentAsIs(host), ok && sent == host; got != want {
			t.Errorf("SentAsIs(%q) = %t, want %t: net/http sends it as %q, written %t", host, got, want, sent, ok)
		}
	}
	for _, host := range []string{
		"", "b\u00fccher.example", "\u0161.example", "aa\xff", " a", "[::1]:8443", "a%zz", "[fe80::1%a b]",
	} {
		check(host)
	}
	for c := range math.MaxUint8 + 1 {
		check(hostLetter + string([]byte{byte(c)}) + hostLetter)
	}
}

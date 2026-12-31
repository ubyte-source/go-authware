package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
)

// loopbackOctet starts every IPv4 loopback address.
const loopbackOctet = 127

// errInsecure is the error the tests pass for a refused URL.
var errInsecure = errors.New("test: insecure URL")

// longLabel is a text longer than the 64 bytes that a cut might keep.
const longLabel = "a-label-longer-than-the-63-bytes-of-a-name-in-dns-and-than-any-cut"

func TestSameOrigin(t *testing.T) {
	t.Parallel()
	const idp = "https://idp.example/tenant"
	tests := []struct {
		a, b string
		same bool
	}{
		{idp, "https://idp.example/keys", true},
		{idp, "HTTPS://IDP.example:443/keys", true},
		{"http://localhost/x", "http://LOCALHOST:80/y", true},
		{"http://[::1]:81/x", "http://[::1]:81/y", true},
		{idp, "https://idp.example:8443/keys", false},
		{idp, "https://idp.example.evil/keys", false},
		{idp, "https://my-idp.example/keys", false},
		{idp, "https://other.example/keys", false},
		{idp, "http://idp.example/keys", false},
		{idp, "http://idp.example:443/x", false},
		{"https://idp.example:80/x", "http://idp.example/x", false},
		{"http://localhost/x", "http://localhost:443/x", false},
		{"http://localhost:8080/x", "http://127.0.0.1:8080/x", false},
		{"https://" + longLabel + "1.example/x", "https://" + longLabel + "2.example/x", false},
		{"https://\u03bf\u03b4\u03bf\u03c2.example/x", "https://\u03bf\u03b4\u03bf\u03c2.example/y", true},
		{"https://\u03bf\u03b4\u03bf\u03c2.example/x", "https://\u03bf\u03b4\u03bf\u03c3.example/x", false},
		{"https://k.example/x", "https://\u212a.example/x", false},
	}
	for _, tc := range tests {
		a, errA := url.Parse(tc.a)
		b, errB := url.Parse(tc.b)
		if errA != nil || errB != nil {
			t.Fatalf("Parse = %v, %v, want two URLs", errA, errB)
		}
		if got, rev := SameOrigin(a, b), SameOrigin(b, a); got != tc.same || rev != tc.same {
			t.Errorf("SameOrigin(%s, %s) = %v (reversed %v), want %v", tc.a, tc.b, got, rev, tc.same)
		}
	}
}

// referenceLoopback restates the loopback rule with package net: localhost,
// an IPv4 literal in 127.0.0.0/8, or the IPv6 literal ::1 without a zone.
func referenceLoopback(host string) bool {
	ip := net.ParseIP(host)
	switch {
	case strings.EqualFold(host, "localhost"):
		return true
	case ip == nil:
		return false
	case strings.Contains(host, ":"):
		return ip.Equal(net.IPv6loopback) && ip.To4() == nil
	}
	return ip[len(ip)-net.IPv4len] == loopbackOctet
}

// referenceCheck returns the URL Check must accept for raw, else the text of
// the error it must return.
func referenceCheck(raw string) (want *url.URL, text string) {
	const prefix = "test: insecure URL: "
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, prefix + "unparseable"
	case u.User != nil:
		return nil, prefix + "userinfo not allowed"
	case u.Hostname() == "":
		return nil, prefix + "missing host"
	case u.Scheme == "https":
		return u, ""
	case u.Scheme == "http" && referenceLoopback(u.Hostname()):
		u.Host = strings.ToLower(u.Host)
		return u, ""
	}
	return nil, fmt.Sprintf(prefix+"scheme %q to host %q", u.Scheme, u.Hostname())
}

func FuzzCheck(f *testing.F) {
	for _, raw := range []string{
		"https://Idp.example.com/X", "http://localhost:8080/t", "http://127.0.0.2/x", "http://[::1]/x",
		"http://[::ffff:127.0.0.1]/x", "http://[0:0:0:0:0:0:0:1]/x", "http://[::1%25lo]/x", "http://127.1/x",
		"https://u:p@idp.example.com/x", "http://@localhost/x", "ftp://h/x", "ftp://localhost/x", "https://:443/x",
		"%zz", "", "https://10.0.0.1:8443/x", "http://LocalHost/X", "ws://localhost/x", "//h/x", "http://u:p@h/x",
		"HTTPS://h/x", "https:opaque", "http://10.0.0.1/x", "http://0.0.0.0/x", "http://128.0.0.1/x", "http://[::2]/x",
		"http://2130706433/x", "http://localhost./x", "http://localhost.evil.test/x", "http://127.255.0.9:1/x",
		"http://:pw@127.0.0.1/x", "http://[::1]:9000/x", "https://u:p@h:bad/x", "http://localhos/x",
		"http://ocalhost/x", "http://my-localhost/x", "http://169.254.169.254/x",
		"wss://h/x", "https://u@h/x", "http://x.localhost/x", "http://126.0.0.1/x",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := Check(raw, errInsecure)
		want, text := referenceCheck(raw)
		if want != nil && (err != nil || got == nil || got.String() != want.String()) {
			t.Fatalf("Check(%q) = %v, %v; want %v", raw, got, err, want)
		}
		if want == nil && (got != nil || !errors.Is(err, errInsecure) || err.Error() != text) {
			t.Fatalf("Check(%q) = %v, %v; want %q", raw, got, err, text)
		}
	})
}

// TestWirePath checks WirePath against EscapedPath, and for an Opaque URL against
// the path of the request target that url.URL.RequestURI returns.
func TestWirePath(t *testing.T) {
	t.Parallel()
	for _, u := range []*url.URL{
		{Path: ""}, {Path: "/a b/./c"}, {Path: "/a/b", RawPath: "/a%2Fb"}, {Path: "/" + longLabel + "/"},
		{Opaque: "//h"}, {Path: "/x", Opaque: "//h/a%2Fb/../c"}, {Opaque: "///p"}, {Opaque: "/a%2Fb//"},
		{Opaque: "a/./b"}, {Opaque: "//u@h:443/x"}, {Opaque: "//h/" + longLabel + "/"}, {Opaque: "/" + longLabel + "="},
	} {
		u.Scheme = SchemeHTTPS
		want := u.EscapedPath()
		if u.Opaque != "" {
			want = u.RequestURI()
			if target, err := url.Parse(want); err == nil && target.IsAbs() {
				want = target.EscapedPath()
			}
		}
		if got := WirePath(u); got != want {
			t.Errorf("WirePath(%s) = %q, want %q", u, got, want)
		}
	}
}

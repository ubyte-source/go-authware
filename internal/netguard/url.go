package netguard

import (
	"cmp"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

const (
	// SchemeHTTP is the scheme Check admits to a loopback host alone.
	SchemeHTTP = "http"
	// SchemeHTTPS is the scheme Check admits to every host.
	SchemeHTTPS = "https"
)

// Check parses raw and returns it when it is an absolute https URL, or an
// http URL to a loopback host, put in lower case, with a host and no userinfo.
// Errors wrap insecure and name no more of raw than its scheme and host.
func Check(raw string, insecure error) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: unparseable", insecure)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo not allowed", insecure)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", insecure)
	}
	switch {
	case u.Scheme == SchemeHTTPS:
		return u, nil
	case u.Scheme == SchemeHTTP && isLoopback(host):
		u.Host = strings.ToLower(u.Host) // net/http sends LOCALHOST through HTTP_PROXY
		return u, nil
	}
	return nil, fmt.Errorf("%w: scheme %q to host %q", insecure, u.Scheme, host)
}

// isLoopback accepts localhost, 127.0.0.0/8 and ::1 in their literal forms.
func isLoopback(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return strings.EqualFold(host, "localhost")
	}
	return addr == netip.IPv6Loopback() || (addr.Is4() && addr.IsLoopback())
}

// SameOrigin reports whether the parsed http or https URLs a and b share scheme, host
// and effective port.
func SameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && sameHost(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
}

// sameHost reports whether a and b are one host name, in any case when both are ASCII:
// two others that Unicode folds together may reach two hosts, as punycode tells apart
// letters such as the two lower-case sigmas.
func sameHost(a, b string) bool {
	return a == b || SentAsIs(a) && SentAsIs(b) && strings.EqualFold(a, b)
}

// effectivePort returns the explicit port of u or the default of its scheme.
func effectivePort(u *url.URL) string {
	return cmp.Or(u.Port(), DefaultPort(u.Scheme))
}

// DefaultPort returns the port that a URL of scheme, http or https, leaves
// implicit.
func DefaultPort(scheme string) string {
	if scheme == SchemeHTTP {
		return "80"
	}
	return "443"
}

// WirePath returns the escaped path that net/http sends in a request to u, empty where
// it sends "/" for want of one: EscapedPath, or when Opaque is set, what follows the
// authority of one that starts with "//", or all of it.
func WirePath(u *url.URL) string {
	if u.Opaque == "" {
		return u.EscapedPath()
	}
	rest, ok := strings.CutPrefix(u.Opaque, "//")
	if !ok {
		return u.Opaque
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[i:]
	}
	return ""
}

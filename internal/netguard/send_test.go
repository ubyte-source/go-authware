package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
)

// roundTrip adapts a function to http.RoundTripper.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// errSend is the failure of a transport.
var errSend = errors.New("test: send failed")

// refusing returns a client whose transport fails every request with err.
func refusing(err error) *http.Client {
	return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, err })}
}

// expecting returns a client whose transport gives answer, to req as it is alone, and
// takes the query off it, as one that moves a key to a header may.
func expecting(t *testing.T, req *http.Request, answer *http.Response) *http.Client {
	t.Helper()
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r != req || len(r.Header) != 0 {
			t.Errorf("sent %+v, want the request as it is, %+v", r, req)
		}
		r.URL.RawQuery = ""
		return answer, nil
	})}
}

// TestExchange sends the request as it is, hands its answer to read, closes the body
// once and returns what read made, or the zero value with the failure of the body, of
// read, of the close, or of all joined; the body names no part of the query in its own.
func TestExchange(t *testing.T) {
	t.Parallel()
	const query, secretEnd = `scope="a"&key=s3cr3t`, "s3cr3t"
	named := func(err error) error {
		return fmt.Errorf("resume of https://example.com/?%s&added=%s: %w", query, secretEnd, err)
	}
	for name, tc := range map[string]struct {
		body, read, closing error
		got                 string
		want                []error
	}{
		"none":  {io.EOF, nil, nil, atLimit, nil},
		"body":  {errRead, nil, nil, "", []error{errRead}},
		"read":  {io.EOF, errSend, nil, "", []error{errSend}},
		"close": {io.EOF, nil, errClose, "", []error{errClose}},
		"named": {named(errRead), errSend, named(errClose), "", []error{errRead, errSend, errClose}},
	} {
		content := iotest.DataErrReader(io.MultiReader(strings.NewReader(atLimit), iotest.ErrReader(tc.body)))
		rc, req := &trackedBody{Reader: content, err: tc.closing}, outbound(t, nil)
		answer := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: rc}
		req.URL.RawQuery = query
		got, err := Exchange(expecting(t, req, answer), req, func(resp *http.Response) (string, error) {
			if resp != answer {
				t.Errorf("%s: read of %+v, want the answer of the transport, %+v", name, resp, answer)
			}
			data, err := ReadSized(resp.Body, 0, testLimit, errTooLarge)
			return string(data), errors.Join(err, tc.read)
		})
		if got != tc.got || rc.closes != 1 || (err == nil) != (tc.want == nil) {
			t.Fatalf("%s: Exchange = %q, %v after %d closes, want %q, %v and 1 close", name, got, err, rc.closes,
				tc.got, tc.want)
		}
		for _, want := range tc.want {
			if !errors.Is(err, want) || strings.Contains(err.Error(), secretEnd) {
				t.Errorf("%s: Exchange = %v, want it to wrap %v and to hold no query", name, err, want)
			}
		}
	}
}

// TestExchangeSwitchedProtocols closes a body of which read takes a byte with no more
// taken, and the connection that a 101 hands over with none.
func TestExchangeSwitchedProtocols(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]string{http.StatusSwitchingProtocols: "", http.StatusBadGateway: atLimit[:1]} {
		sent, req := strings.NewReader(atLimit), outbound(t, nil)
		conn := &trackedBody{Reader: sent}
		answer := &http.Response{StatusCode: status, Header: http.Header{}, Body: conn}
		got, err := Exchange(expecting(t, req, answer), req, func(resp *http.Response) ([]byte, error) {
			return io.ReadAll(io.LimitReader(resp.Body, 1))
		})
		if string(got) != want || err != nil || conn.closes != 1 || sent.Len() != len(atLimit)-len(want) {
			t.Fatalf("Exchange(%d) = %q, %v with %d bytes unread after %d closes, want %q, the others and 1 close",
				status, got, err, sent.Len(), conn.closes, want)
		}
	}
}

// TestExchangeTransportFailure wraps a transport failure, left as it was, as a failed
// send and does not call read: no URL keeps its query, which can hold a credential; a
// timeout stays one.
func TestExchangeTransportFailure(t *testing.T) {
	t.Parallel()
	const query = `key="s3cr3t"?x`
	nested := func(err error) error { return &url.Error{Op: "Get", URL: "https://b.example/?key=s3cr3t", Err: err} }
	for _, tc := range []struct {
		err     error
		want    string
		timeout bool
	}{
		{errSend, "test: send failed", false},
		{errSigner, "test: signed by ...", false},
		{nested(errSend), "Get ...: test: send failed", false},
		{nested(nil), "Get ...: %!s(<nil>)", false},
		{nested(context.DeadlineExceeded), "Get ...: context deadline exceeded", true},
		{nested(&tls.CertificateVerificationError{Err: errSigner}),
			`Get ...: tls: failed to verify certificate: test: signed by "a"`, false},
		{fmt.Errorf("https://example.com/?%s gives up on /?%[1]s&key=s3cr3t for /?key=s3cr3t in time: %w", query,
			context.DeadlineExceeded),
			"https://example.com/? gives up on /? for /? in time: context deadline exceeded", true},
	} {
		own := tc.err.Error()
		r := outbound(t, nil)
		r.URL.RawQuery = query
		got, err := Exchange(Client(refusing(tc.err), 0), r, func(*http.Response) (string, error) {
			t.Error("read called after a failed send, want no read")
			return atLimit, nil
		})
		want := `send request: Post "https://example.com/": ` + tc.want
		var sent *url.Error
		timeout := errors.As(err, &sent) && sent.Timeout()
		if got != "" || err == nil || !errors.Is(err, tc.err) || err.Error() != want || timeout != tc.timeout {
			t.Errorf("Exchange = %q, %v, a timeout %t; want %s, wrapping the failure, a timeout %t", got, err,
				timeout, want, tc.timeout)
		}
		if tc.err.Error() != own {
			t.Errorf("the transport's own failure reads %v after Exchange, want %s", tc.err, own)
		}
	}
}

// TestExchangeBrokenAnswer reports an answer that net/http cannot parse, in its head or
// in its trailer, without a word of it: only the error it wraps quotes the line.
func TestExchangeBrokenAnswer(t *testing.T) {
	t.Parallel()
	const line, cause = "Set-Cookie sid=s3cr3t", "malformed MIME header"
	var answer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("Hijack = %v, want the connection", err)
			return
		}
		_, err = io.WriteString(conn, answer)
		if err = errors.Join(err, conn.Close()); err != nil {
			t.Errorf("answer = %v, want it sent", err)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct{ head, want string }{
		{"", `send request: Post "` + srv.URL + `": net/http: HTTP/1.x transport connection broken: ` + cause},
		{"Transfer-Encoding: chunked\r\n\r\n0\r\n", "read body: " + cause},
	} {
		answer = "HTTP/1.1 200 OK\r\n" + tc.head + line + "\r\n\r\n"
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, http.NoBody)
		if err != nil {
			t.Fatalf("NewRequestWithContext = %v, want a request", err)
		}
		_, err = Exchange(Client(srv.Client(), 0), req, func(resp *http.Response) ([]byte, error) {
			return ReadSized(resp.Body, resp.ContentLength, testLimit, errTooLarge)
		})
		var quoting textproto.ProtocolError
		if !errors.As(err, &quoting) || !strings.Contains(string(quoting), line) || err.Error() != tc.want {
			t.Errorf("Exchange answered %q = %v, want %s, wrapping the error that quotes it", answer, err, tc.want)
		}
	}
}

// TestUnqueried takes out the query asked for, with a space in it too, and any other up
// to a space or a quote, and returns an error whose text holds none as it is.
func TestUnqueried(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ query, text, want string }{
		{"", "why? ", "why? "},
		{"a=1", "a=1: ", "a=1: "},
		{"a=1", "lost /t?a=1&key=s3cr3t twice: ", "lost /t? twice: "},
		{"a 1", "lost /t?a 1 twice: ", "lost /t? twice: "},
		{"", "lost \"/t?!key=s3cr3t?x\" at /?\xff: ", "lost \"/t?\" at /? "},
	} {
		err := fmt.Errorf("%s%w", tc.text, errSend)
		got, want := unqueried(err, tc.query), tc.want+errSend.Error()
		var other *reworded
		if got.Error() != want || !errors.Is(got, errSend) || errors.As(got, &other) == (tc.want == tc.text) {
			t.Errorf("unqueried(%v, %q) = %v, want %s, wrapping the error when its text changes", err, tc.query, got,
				want)
		}
	}
}

// TestUnquoted ends an error of net/textproto at its first colon, puts dots in place of
// the first quote to the last before the text of a refused certificate at the end, and
// returns an error whose text neither changes as it is.
func TestUnquoted(t *testing.T) {
	t.Parallel()
	const answer = "malformed MIME header line: Set-Cookie: sid=s3cr3t"
	const signed = `tls: failed to verify certificate: test: signed by "a"`
	refused := &tls.CertificateVerificationError{Err: errSigner}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("broken: %w, twice: %s", textproto.ProtocolError(answer), answer),
			"broken: malformed MIME header line, twice: malformed MIME header line"},
		{textproto.ProtocolError(`"`), "..."},
		{fmt.Errorf(`got ["1" "\"2"] at once: %w`, errSend), "got [...] at once: test: send failed"},
		{fmt.Errorf(`got ["1" "\"2"] at once: %w`, errSigner), "got [..."},
		{errSend, errSend.Error()},
		{fmt.Errorf("handshake: %w", refused), "handshake: " + signed},
		{fmt.Errorf("handshake with %q: %w", "b", refused), "handshake with ...: " + signed},
		{fmt.Errorf("%w, not by %q", refused, "b"), "tls: failed to verify certificate: test: signed by ..."},
	} {
		got := unquoted(tc.err)
		var other *reworded
		if got.Error() != tc.want || !errors.Is(got, tc.err) || errors.As(got, &other) == (tc.want == tc.err.Error()) {
			t.Errorf("unquoted(%v) = %v, want %s, wrapping the error when its text changes", tc.err, got, tc.want)
		}
	}
}

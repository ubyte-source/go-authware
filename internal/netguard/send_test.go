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

// answering returns a client whose transport answers status and body.
func answering(status int, rc io.ReadCloser) *http.Client {
	return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: rc}, nil
	})}
}

// TestExchange hands read the response with its body open, then closes it
// once and returns what read made.
func TestExchange(t *testing.T) {
	t.Parallel()
	rc := &trackedBody{Reader: strings.NewReader(atLimit)}
	read := func(resp *http.Response) (string, error) {
		if resp.StatusCode != http.StatusAccepted || resp.Body != rc || rc.closes != 0 {
			t.Errorf("read got %+v after %d closes, want the 202 with its body open", resp, rc.closes)
		}
		return atLimit, nil
	}
	if got, err := Exchange(answering(http.StatusAccepted, rc), outbound(t, nil), read); err != nil || got != atLimit ||
		rc.closes != 1 {
		t.Fatalf("Exchange = %q, %v after %d closes, want 12345 and 1 close", got, err, rc.closes)
	}
}

// TestExchangeSwitchedProtocols reads nothing of the connection that a 101 hands over
// and closes it.
func TestExchangeSwitchedProtocols(t *testing.T) {
	t.Parallel()
	conn := &trackedBody{Reader: iotest.ErrReader(errRead)}
	got, err := Exchange(answering(http.StatusSwitchingProtocols, conn), outbound(t, nil),
		func(resp *http.Response) ([]byte, error) { return io.ReadAll(resp.Body) })
	if len(got) != 0 || err != nil || conn.closes != 1 {
		t.Fatalf("Exchange(101) = %q, %v after %d closes, want an empty body and 1 close", got, err, conn.closes)
	}
}

// TestExchangeFailures returns the zero value with the failure of the read,
// of the close, or of both joined.
func TestExchangeFailures(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		readErr, closeErr error
		want              []error
	}{
		"read":  {errRead, nil, []error{errRead}},
		"close": {nil, errClose, []error{errClose}},
		"both":  {errRead, errClose, []error{errRead, errClose}},
	} {
		rc := &trackedBody{Reader: strings.NewReader(atLimit), err: tc.closeErr}
		got, err := Exchange(answering(http.StatusOK, rc), outbound(t, nil), func(*http.Response) (string, error) {
			return atLimit, tc.readErr
		})
		if got != "" || rc.closes != 1 || err == nil {
			t.Fatalf("%s: Exchange = %q, %v after %d closes, want the zero value, a failure and 1 close", name, got,
				err, rc.closes)
		}
		for _, want := range tc.want {
			if !errors.Is(err, want) {
				t.Errorf("%s: Exchange = %v, want it to wrap %v", name, err, want)
			}
		}
	}
}

// TestExchangeTransportFailure wraps a transport failure, left as it was, as a failed
// send and does not call read: no URL keeps its query, which can hold a credential; a
// timeout stays one.
func TestExchangeTransportFailure(t *testing.T) {
	t.Parallel()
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
	} {
		own := tc.err.Error()
		r := outbound(t, nil)
		r.URL.RawQuery = "key=s3cr3t"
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
		_, err = Exchange(Client(nil, 0), req, func(resp *http.Response) ([]byte, error) {
			return ReadSized(resp.Body, resp.ContentLength, testLimit, errTooLarge)
		})
		var quoting textproto.ProtocolError
		if !errors.As(err, &quoting) || !strings.Contains(string(quoting), line) || err.Error() != tc.want {
			t.Errorf("Exchange answered %q = %v, want %s, wrapping the error that quotes it", answer, err, tc.want)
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
		{textproto.ProtocolError(answer), "malformed MIME header line"},
		{fmt.Errorf("broken: %w, twice: %s", textproto.ProtocolError(answer), answer),
			"broken: malformed MIME header line, twice: malformed MIME header line"},
		{textproto.ProtocolError(`"`), "..."},
		{fmt.Errorf(`got ["1" "\"2"] at once: %w`, errSigner), "got [..."},
		{fmt.Errorf(`got ["1" "\"2"] at once: %w`, errSend), "got [...] at once: test: send failed"},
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

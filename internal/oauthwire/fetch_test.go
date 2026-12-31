package oauthwire

import (
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
)

// answerTransport answers every request with status and body, declaring a size
// that no memory holds.
type answerTransport struct {
	body   *closeBody
	status int
}

func (a answerTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: a.status, Header: http.Header{}, Body: a.body, ContentLength: math.MaxInt64}, nil
}

// errRead is the failure of a body that breaks while it is read.
var errRead = errors.New("test: read failed")

// refusal is what refuse makes of an answer that is not 2xx.
type refusal struct {
	status      int
	code        string
	description string
}

func (*refusal) Error() string { return "test: refused" }

// refuse is the refused function of the fetch tests.
func refuse(status int, code, description string) error {
	return &refusal{status: status, code: code, description: description}
}

// fetchBody runs Fetch against a transport answering status and body.
func fetchBody(t *testing.T, status int, body *closeBody, limit int64) (string, error) {
	t.Helper()
	client := &http.Client{Transport: answerTransport{body: body, status: status}}
	return Fetch(client, NewGetRequest(t.Context(), tokenURL()), limit, errTooLarge, refuse)
}

// refusedAs returns the refusal err carries, or the zero refusal.
func refusedAs(err error) refusal {
	var r *refusal
	if errors.As(err, &r) {
		return *r
	}
	return refusal{}
}

// The size of the answer of the fetch tests, and the last 2xx status.
const (
	bodySize    = int64(len(testBody))
	lastSuccess = 299
)

func TestFetch(t *testing.T) {
	t.Parallel()
	for status, sent := range map[int]string{
		http.StatusOK: oddText + "/", http.StatusCreated: "", lastSuccess: oddText + "=",
	} {
		body := &closeBody{Reader: strings.NewReader(sent)}
		if got, err := fetchBody(t, status, body, int64(len(sent))); err != nil || got != sent || body.closes != 1 {
			t.Errorf("status %d: Fetch = %q, %v after %d closes, want the body after 1", status, got, err, body.closes)
		}
	}
	// An error object that ends at 4 KiB, the most that is read of a refusal.
	coded := `{"error":"Invalid\u0001/","error_description":"` + testBody + `\u0001="`
	coded += strings.Repeat(" ", 4<<10-1-len(coded)) + "}"
	_, err := fetchBody(t, http.StatusUnauthorized, &closeBody{Reader: strings.NewReader(coded)}, bodySize)
	if want := (refusal{http.StatusUnauthorized, "Invalid\x01/", testBody + "\x01="}); refusedAs(err) != want {
		t.Errorf("coded refusal: Fetch = %v, want %+v", err, want)
	}
}

// TestFetchAnswerRepeatedQuery ends the words of a refusal, not its code, where they
// repeat the query of the URL, though the transport takes it off, or the one it sent.
func TestFetchAnswerRepeatedQuery(t *testing.T) {
	t.Parallel()
	sent := func(query string) *http.Request { return &http.Request{URL: &url.URL{RawQuery: query}} }
	for _, tc := range []struct {
		request           *http.Request
		query, said, want string
		status            int
	}{
		{nil, "v=1&key=s3cr3t", "no route ?v=1&key=s3cr3t", "no route", http.StatusNotFound},
		{&http.Request{}, "client", "no route ?client", "no route", http.StatusFound},
		{sent(""), "s3%20Cr3t==", "no route s3%20Cr3t==", "no route", http.StatusServiceUnavailable},
		{sent("s3cr3t"), "", "no route ?s3cr3t", "no route", http.StatusNotFound},
		{sent("key=s3cr3t&v=1"), "v=1", "no route key=s3cr3t", "no route", http.StatusNotFound},
		{sent(""), "", "what route? key=1", "what route? key=1", http.StatusNotFound},
	} {
		for _, end := range []error{io.EOF, errRead} {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				r.URL.RawQuery = ""
				text := strings.NewReader(`{"error":"invalid_client","error_description":"` + tc.said + `"}`)
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Request: tc.request,
					Body: io.NopCloser(io.MultiReader(text, iotest.ErrReader(end)))}, nil
			})}
			req := NewGetRequest(t.Context(), tokenURL())
			req.URL.RawQuery = tc.query
			_, err := FetchAnswer(client, req, bodySize, errTooLarge, refuse)
			if want := (refusal{tc.status, "invalid_client", tc.want}); refusedAs(err) != want {
				t.Errorf("query %q, answer %q, %v: FetchAnswer = %+v, want %+v", tc.query, tc.said, end,
					refusedAs(err), want)
			}
		}
	}
}

// TestFetchRefuses fails an answer that is not 2xx with the error of its refusal alone,
// whether or not it has a body.
func TestFetchRefuses(t *testing.T) {
	t.Parallel()
	for status, sent := range map[int]string{
		http.StatusOK - 1: testBody, lastSuccess + 1: testBody, http.StatusNotFound: "",
	} {
		body := &closeBody{Reader: strings.NewReader(sent)}
		got, err := fetchBody(t, status, body, bodySize)
		if want := (refusal{status: status, description: sent}); got != "" || refusedAs(err) != want ||
			err.Error() != "test: refused" || body.closes != 1 {
			t.Errorf("status %d: Fetch = %q, %v after %d closes, want %+v alone after 1", status, got, err, body.closes,
				want)
		}
	}
}

// TestFetchReadsTheStatusFirst refuses an error answer over any limit by its
// status, reading only its first 4 KiB.
func TestFetchReadsTheStatusFirst(t *testing.T) {
	t.Parallel()
	const errorBodyRead = 4 << 10
	src := strings.NewReader(strings.Repeat("x", 3*errorBodyRead))
	body := &closeBody{Reader: src}
	got, err := fetchBody(t, http.StatusServiceUnavailable, body, bodySize)
	if r := refusedAs(err); got != "" || r.status != http.StatusServiceUnavailable || errors.Is(err, errTooLarge) ||
		src.Len() != 2*errorBodyRead || body.closes != 1 {
		t.Fatalf("oversized 503: Fetch = %q, %v with %d bytes unread after %d closes; want its refusal, %d unread, "+
			"1 close", got, err, src.Len(), body.closes, 2*errorBodyRead)
	}
}

// TestFetchRejectsAFailedRead refuses an error answer by what arrived before its body
// failed, joining a failed close, and fails with a send, a read or a close that fails
// and past the limit.
func TestFetchRejectsAFailedRead(t *testing.T) {
	t.Parallel()
	failing := &closeBody{Reader: io.MultiReader(strings.NewReader(testBody), iotest.ErrReader(errRead)), err: errClose}
	_, err := fetchBody(t, http.StatusBadGateway, failing, bodySize)
	const want = "test: refused\nread body: test: read failed\nclose body: test: close failed"
	if refusedAs(err) != (refusal{status: http.StatusBadGateway, description: testBody}) || err.Error() != want ||
		!errors.Is(err, errRead) || !errors.Is(err, errClose) || failing.closes != 1 {
		t.Errorf("refusal read failure: Fetch = %v after %d closes, want the refusal of what arrived, the read "+
			"failure and the close failure after 1", err, failing.closes)
	}
	for want, transport := range map[error]http.RoundTripper{
		errSend:     roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errSend }),
		errRead:     answerTransport{&closeBody{Reader: iotest.ErrReader(errRead)}, http.StatusOK},
		errTooLarge: answerTransport{&closeBody{Reader: strings.NewReader(testBody + "x")}, http.StatusOK},
		errClose:    answerTransport{&closeBody{Reader: strings.NewReader(testBody), err: errClose}, http.StatusOK},
	} {
		client := &http.Client{Transport: transport}
		got, err := Fetch(client, NewGetRequest(t.Context(), tokenURL()), bodySize, errTooLarge, refuse)
		if got != "" || !errors.Is(err, want) {
			t.Errorf("Fetch = %q, %v, want %v", got, err, want)
		}
	}
}

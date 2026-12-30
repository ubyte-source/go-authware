package netguard

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
)

// Exchange sends req, built from a URL its caller checked, through client, returns
// what read makes of the response and closes its body; a failed send fails it,
// and so do a failed read and close, joined, with the zero T. A 101 reads empty.
func Exchange[T any](client *http.Client, req *http.Request, read func(*http.Response) (T, error)) (T, error) {
	var zero T
	resp, err := client.Do(req) //nolint:gosec // G704: callers build req from a policy-checked URL
	if err != nil {
		return zero, fmt.Errorf("send request: %w", masked(err))
	}
	body := resp.Body
	if resp.StatusCode == http.StatusSwitchingProtocols {
		resp.Body = http.NoBody // no timeout ends a read of the connection a 101 hands over
	}
	v, readErr := read(resp)
	if err := joinClose(readErr, body.Close()); err != nil {
		return zero, err
	}
	return v, nil
}

// masked returns err, the error of a failed send, without what may hold a credential in
// its text: the query of the URL and what the cause quotes.
func masked(err error) error {
	var sent *url.Error
	if errors.As(err, &sent) {
		sent.URL, _, _ = strings.Cut(sent.URL, "?")
		sent.Err = unquoted(sent.Err)
	}
	return err
}

// reworded is err under another text.
type reworded struct {
	err  error
	text string
}

// Error returns the other text.
func (e *reworded) Error() string { return e.text }

// Unwrap returns err, which keeps its own.
func (e *reworded) Unwrap() error { return e.err }

// Timeout reports whether err is a timeout, which url.Error asks of its cause alone.
func (e *reworded) Timeout() bool {
	var cause interface{ Timeout() bool }
	return errors.As(e.err, &cause) && cause.Timeout()
}

// unquoted returns err, not nil, without the words of an answer that net/http cannot
// parse: an error of net/textproto ends at its first colon, and dots stand for all that
// err quotes before the end, which keeps the text of a certificate crypto/tls refuses.
func unquoted(err error) error {
	text := err.Error()
	var line textproto.ProtocolError
	if errors.As(err, &line) {
		kind, _, _ := strings.Cut(line.Error(), ":")
		text = strings.ReplaceAll(text, line.Error(), kind)
	}
	head := text
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		head = strings.TrimSuffix(text, certificate.Error())
	}
	if from := strings.IndexByte(head, '"'); from >= 0 {
		text = text[:from] + "..." + text[strings.LastIndexByte(head, '"')+1:]
	}
	if text == err.Error() {
		return err
	}
	return &reworded{err: err, text: text}
}

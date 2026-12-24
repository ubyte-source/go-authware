package oauthwire

import (
	"net/http"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
)

// Answer is the answer of an endpoint, its body read and closed.
type Answer struct {
	// Header is the header of the answer as the transport returned it.
	Header http.Header
	// Body is the whole body, within the bound of the call that read it.
	Body []byte
	// Status is the status code, of any class from Send and 2xx from FetchAnswer.
	Status int
}

// Send sends req, a token request, through client and returns the answer, its
// body read within MaxTokenBody bytes from its ContentLength and closed; it fails
// with tooLarge past that bound, and when the send, the read or the close fails.
func Send(client *http.Client, req *http.Request, tooLarge error) (Answer, error) {
	return netguard.Exchange(client, req, func(resp *http.Response) (Answer, error) {
		return readAnswer(resp, MaxTokenBody, tooLarge)
	})
}

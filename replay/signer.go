package replay

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// Signer attaches the anti-replay headers to outbound requests, signing a valid
// ASCII host with its letters lowercased and without an IPv6 zone. It implements
// cred.Signer and is safe for concurrent use.
type Signer struct {
	mac    *macScratch
	bodies *netguard.Digester
}

// NewSigner returns a Signer keyed with key; a key shorter than 32 bytes fails
// with [ErrShortKey].
func NewSigner(key secret.Value) (*Signer, error) {
	mac, err := newMACScratch(key)
	if err != nil {
		return nil, err
	}
	return &Signer{mac: mac, bodies: new(netguard.Digester)}, nil
}

// Sign refuses an invalid host with [ErrInvalidHost], then sets a timestamp, a
// crypto/rand nonce and the signature headers on r once it hashes the body as the
// package comment states, failing with [ErrInvalidBody] on a bad one.
func (s *Signer) Sign(_ context.Context, r *http.Request) error {
	sent := asRead(r)
	if !netguard.SentAsIs(cmp.Or(sent.Host, sent.URL.Host)) {
		return ErrInvalidHost
	}
	var body *[sha256.Size]byte
	if hasBody(r) {
		sum, err := s.bodies.Digest(r, maxBodyBytes, errBodyOverLimit)
		if err != nil {
			return invalidBody(err)
		}
		body = &sum
	}
	st := s.mac.get()
	defer s.mac.put(st)
	_, _ = rand.Read(st.random[:])
	b := st.input(sent, body)
	ts := len(b)
	b = strconv.AppendInt(b, time.Now().Unix(), decimalBase)
	nonce := len(b) + 1
	b = hex.AppendEncode(append(b, '\n'), st.random[:])
	sig := len(b)
	st.buf = hex.AppendEncode(b, s.mac.keyedSum(st, b))
	// The three values share one string, and their header slices one array.
	values := string(st.buf[ts:])
	nonce, sig = nonce-ts, sig-ts
	vals := []string{values[:nonce-1], values[nonce:sig], values[sig:]}
	if r.Header == nil {
		r.Header = http.Header{}
	}
	h := r.Header
	h[HeaderTimestamp], h[HeaderNonce], h[HeaderSignature] = vals[:1:1], vals[1:2:2], vals[2:]
	return nil
}

// asRead returns r with the URL and the Host that a server reads: net/http sends an
// Opaque URL as it is, and an authority in it takes the place of the Host. One that no
// server can read stays.
func asRead(r *http.Request) *http.Request {
	if r.URL.Opaque == "" {
		return r
	}
	u, err := url.ParseRequestURI(r.URL.RequestURI())
	if err != nil {
		return r
	}
	c := *r
	c.URL, c.Host = u, cmp.Or(u.Host, r.Host, r.URL.Host)
	return &c
}

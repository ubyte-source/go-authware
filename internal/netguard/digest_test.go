package netguard

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

// errCopy is the failure of a GetBody copy.
var errCopy = errors.New("test: body copy failed")

// digest returns the SHA-256 that Digester.Digest reports for body.
func digest(body string) [sha256.Size]byte { return sha256.Sum256([]byte(body)) }

// largeRepeats makes a 10 KB body of a digit run.
const largeRepeats = 1000

// TestDigesterDigestBuffers reads a body without GetBody, which declares no size or no
// more than its own, into one that can be sent again and declares its own, http.NoBody
// for an empty one; before a Trailer it stays a body that declares what it did.
func TestDigesterDigestBuffers(t *testing.T) {
	t.Parallel()
	var d Digester
	trailer := http.Header{"X-Sum": nil}
	for _, tc := range []struct {
		trailer        http.Header
		body, sent     string
		declared, want int64
	}{
		{nil, atLimit, atLimit, 0, testLimit}, {nil, atLimit, atLimit, 1, testLimit},
		{nil, atLimit, atLimit, testLimit, testLimit}, {http.Header{}, "", noBody, -1, 0},
		{trailer, atLimit, atLimit, -1, -1}, {trailer, "", "", 0, 0},
	} {
		original := &trackedBody{Reader: strings.NewReader(tc.body)}
		r := outbound(t, original)
		r.ContentLength, r.Trailer = tc.declared, tc.trailer
		got, err := d.Digest(r, testLimit, errTooLarge)
		if err != nil || got != digest(tc.body) || original.closes != 1 || r.ContentLength != tc.want {
			t.Fatalf("Digest(%q) = %x, %v after %d closes, length %d, want its digest after 1, length %d", tc.body, got,
				err, original.closes, r.ContentLength, tc.want)
		}
		body := r.Body
		for i := range 3 {
			if got := textOf(t, body); got != tc.sent {
				t.Fatalf("copy %d of the body %q = %q, want %q", i, tc.body, got, tc.sent)
			}
			if body, err = r.GetBody(); err != nil {
				t.Fatalf("GetBody = %v, want a copy", err)
			}
		}
	}
}

// noBody stands for http.NoBody among the texts of textOf.
const noBody = "http.NoBody"

// textOf reads body to its end.
func textOf(t *testing.T, body io.ReadCloser) string {
	t.Helper()
	if body == http.NoBody {
		return noBody
	}
	text, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("ReadAll = %v, want the text of the body", err)
	}
	return string(text)
}

// TestDigesterDigestStreams digests the GetBody copy of each body for itself, also
// after one cut short, closes it once and leaves r.Body alone.
func TestDigesterDigestStreams(t *testing.T) {
	t.Parallel()
	var d Digester
	for _, in := range []string{"first", "", strings.Repeat("0123456789", largeRepeats)} {
		sent, fresh := &trackedBody{Reader: strings.NewReader("sent")}, &trackedBody{Reader: strings.NewReader(in)}
		r := outbound(t, sent)
		r.GetBody = func() (io.ReadCloser, error) { return fresh, nil }
		got, err := d.Digest(r, int64(len(in)), errTooLarge)
		if err != nil || got != digest(in) || fresh.closes != 1 || sent.closes != 0 || r.Body != sent {
			t.Fatalf("Digest(%.5q) = %x, %v after %d closes, want its digest after 1 with r.Body untouched", in, got,
				err, fresh.closes)
		}
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(io.MultiReader(strings.NewReader("cut"), iotest.ErrReader(errSigner))), nil
		}
		if _, err = d.Digest(r, wideLimit, errTooLarge); !errors.Is(err, errSigner) {
			t.Fatalf("Digest of a body cut short = %v, want the failure of its reader", err)
		}
	}
}

// TestDigesterDigestAllocs pins the pooled scratch of a streamed copy: a 10 KB copy
// streams through it and allocates nothing, nor does a copy past the limit. A body
// without GetBody takes the room for the size it declares once, and what holds it.
func TestDigesterDigestAllocs(t *testing.T) {
	var d Digester
	var s strings.Reader
	large := strings.Repeat("0123456789", largeRepeats)
	r := outbound(t, strings.NewReader("sent"))
	copied := io.NopCloser(&s)
	r.GetBody = func() (io.ReadCloser, error) { s.Reset(large); return copied, nil }
	assertAllocs(t, 0, func() {
		if _, err := d.Digest(r, int64(len(large)), errTooLarge); err != nil {
			t.Fatalf("Digest = %v, want the digest", err)
		}
		if _, err := d.Digest(r, int64(len(large))-1, errTooLarge); !errors.Is(err, errTooLarge) {
			t.Fatalf("Digest past the limit = %v, want errTooLarge", err)
		}
	})
	// Four allocations: the room, then the reader, the NopCloser and the GetBody of it.
	assertAllocs(t, 4, func() {
		s.Reset(large[:readHint])
		r.Body, r.GetBody, r.ContentLength = copied, nil, readHint
		if _, err := d.Digest(r, readHint, errTooLarge); err != nil {
			t.Fatalf("Digest without GetBody = %v, want the digest", err)
		}
	})
}

// TestDigestStateStream streams a body in chunks of 4 KiB and keeps no reference to it
// in the scratch that outlives it.
func TestDigestStateStream(t *testing.T) {
	st := digestState{h: sha256.New()}
	if err := st.stream(strings.NewReader(atLimit), testLimit, errTooLarge); err != nil || st.limited.R != nil ||
		len(st.chunk) != 4<<10 {
		t.Fatalf("stream = %v in chunks of %d and holds %v, want nil, 4096 and no body held", err, len(st.chunk),
			st.limited.R)
	}
}

func TestDigesterDigestRejects(t *testing.T) {
	t.Parallel()
	var d Digester
	copying := func(rc io.ReadCloser, err error) *http.Request {
		r := outbound(t, strings.NewReader("1"))
		r.GetBody = func() (io.ReadCloser, error) { return rc, err }
		return r
	}
	// The byte past the limit comes with a read failure, which counts for less.
	over := func(err error) *trackedBody {
		r := io.MultiReader(strings.NewReader(pastLimit), iotest.ErrReader(errSigner))
		return &trackedBody{Reader: iotest.DataErrReader(r), err: err}
	}
	one := func(err error) *trackedBody { return &trackedBody{Reader: strings.NewReader("1"), err: err} }
	broken := io.NopCloser(io.MultiReader(strings.NewReader("1"), iotest.ErrReader(errSigner)))
	declaring := func(size int64, payload io.Reader) *http.Request {
		r := outbound(t, payload)
		r.ContentLength = size
		return r
	}
	for _, tc := range []struct {
		r     *http.Request
		cause error
		want  string
	}{
		{outbound(t, over(nil)), errTooLarge, "test: body too large"},
		{declaring(testLimit+1, over(nil)), errTooLarge, "test: body too large"},
		{copying(over(errClose), nil), errTooLarge, "test: body too large\nclose body: test: close failed"},
		{copying(nil, errCopy), errCopy, "copy body: test: body copy failed"},
		{copying(broken, nil), errSigner, "read body: test: signed by ..."},
		{outbound(t, one(errClose)), errClose, "close body: test: close failed"},
		{declaring(2, one(nil)), io.ErrUnexpectedEOF, "read body: unexpected EOF"},
	} {
		body := tc.r.Body
		got, err := d.Digest(tc.r, testLimit, errTooLarge)
		if got != [sha256.Size]byte{} || !errors.Is(err, tc.cause) || err.Error() != tc.want {
			t.Errorf("Digest = %x, %v, want %s, wrapping the cause", got, err, tc.want)
		}
		if consumed := tc.r.GetBody == nil; consumed && tc.r.Body != http.NoBody || !consumed && tc.r.Body != body {
			t.Errorf("%s: body after Digest = %v, want http.NoBody once read and closed, else untouched", tc.want,
				tc.r.Body)
		}
	}
}

// overlapped is a hash that runs meanwhile before its first sum.
type overlapped struct {
	hash.Hash

	meanwhile func()
}

func (h *overlapped) Sum(b []byte) []byte {
	meanwhile := h.meanwhile
	h.meanwhile = func() {}
	meanwhile()
	return h.Hash.Sum(b)
}

// TestDigesterDigestOverlapping digests a body while the copy of another is opened, in
// several goroutines at once, and while the sum of another is taken: each gets its own
// digest. It repeats as the race detector drops one pooled value in four.
func TestDigesterDigestOverlapping(t *testing.T) {
	t.Parallel()
	var d Digester
	check := func(body string, meanwhile func()) {
		r := outbound(t, strings.NewReader("sent"))
		r.GetBody = func() (io.ReadCloser, error) { meanwhile(); return io.NopCloser(strings.NewReader(body)), nil }
		if got, err := d.Digest(r, testLimit, errTooLarge); err != nil || got != digest(body) {
			t.Errorf("Digest(%s) = %x, %v, want its own digest", body, got, err)
		}
	}
	none := func() {}
	for range 8 {
		d.pool.Put(&digestState{h: &overlapped{Hash: sha256.New(), meanwhile: func() { check("inner", none) }}})
		check("outer", none)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { check("outer", func() { check("inner", none) }) })
	}
	wg.Wait()
}

// pieces reads data at most size bytes at a time, each behind a read of nothing.
type pieces struct {
	data   []byte
	size   int
	paused bool
}

func (p *pieces) Read(b []byte) (int, error) {
	if p.paused = !p.paused; p.paused {
		return 0, nil
	}
	if len(p.data) == 0 {
		return 0, io.EOF
	}
	n := copy(b[:min(len(b), p.size)], p.data)
	p.data = p.data[n:]
	return n, nil
}

// The body length of a FuzzDigesterDigest seed, past the 8 KiB read hint, and its piece
// argument: reads of piece+1 bytes.
const (
	overHint  = 9000
	seedChunk = 3
)

// FuzzDigesterDigest checks Digest against sha256.Sum256 under the limit and
// errTooLarge above it, for a body read in pieces of every size, from its copy or
// buffered without GetBody.
func FuzzDigesterDigest(f *testing.F) {
	for _, buffered := range []bool{false, true} {
		for piece := range byte(2) {
			f.Add([]byte(atLimit), uint16(testLimit), piece, buffered)
			f.Add([]byte(pastLimit), uint16(testLimit), piece, buffered)
			f.Add([]byte("1"), uint16(0), piece, buffered)
		}
	}
	f.Add(bytes.Repeat([]byte("x"), overHint), uint16(overHint), byte(seedChunk), false)
	f.Fuzz(func(t *testing.T, body []byte, limit uint16, piece byte, buffered bool) {
		var d Digester
		source := func() *pieces { return &pieces{data: body, size: int(piece) + 1} }
		r := outbound(t, source())
		r.ContentLength = int64(len(body))
		if !buffered {
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(source()), nil }
		}
		got, err := d.Digest(r, int64(limit), errTooLarge)
		switch {
		case len(body) > int(limit):
			if got != [sha256.Size]byte{} || !errors.Is(err, errTooLarge) || err.Error() != errTooLarge.Error() {
				t.Fatalf("Digest(%d bytes, limit %d) = %x, %v, want the zero digest and errTooLarge itself", len(body),
					limit, got, err)
			}
		case err != nil || got != sha256.Sum256(body):
			t.Fatalf("Digest(%d bytes, limit %d) = %x, %v, want %x", len(body), limit, got, err, sha256.Sum256(body))
		}
	})
}

package netguard

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

// readHint is the most room a declared size makes, 8 KiB.
const readHint = 8 << 10

// inbound returns a request with body, declared to be of length bytes.
func inbound(t *testing.T, body io.Reader, length int64) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", body)
	r.ContentLength = length
	return r
}

func TestReadRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		body   string
		length int64
		room   int
	}{
		{"1", testLimit, testLimit + 1}, {"1", 1, 2}, {atLimit, -1, bytes.MinRead}, {"", 0, bytes.MinRead},
		{"1", math.MaxInt64, bytes.MinRead},
	} {
		got, err := ReadRequest(inbound(t, strings.NewReader(tc.body), tc.length), testLimit, errTooLarge)
		if err != nil || string(got) != tc.body || cap(got) != tc.room {
			t.Fatalf("ReadRequest(%q, length %d) = %q, %v in %d bytes, want the body in %d", tc.body, tc.length, got,
				err, cap(got), tc.room)
		}
	}
}

// TestReadRequestRefuses gives no data of a body over the limit, read one byte past it,
// nor of one cut short.
func TestReadRequestRefuses(t *testing.T) {
	t.Parallel()
	const unread = "789"
	over := strings.NewReader(pastLimit + unread)
	got, err := ReadRequest(inbound(t, over, testLimit+1), testLimit, errTooLarge)
	if got != nil || !errors.Is(err, errTooLarge) || err.Error() != errTooLarge.Error() || over.Len() != len(unread) {
		t.Fatalf("over limit = %q, %v with %d bytes unread, want no data, errTooLarge itself and 3", got, err,
			over.Len())
	}
	got, err = ReadRequest(inbound(t, iotest.ErrReader(io.ErrUnexpectedEOF), 1), testLimit, errTooLarge)
	if got != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("body cut short = %q, %v, want no data and io.ErrUnexpectedEOF", got, err)
	}
}

// TestReadSizedRoom makes room for a declared size from 1 to the limit, 8 KiB at most,
// so a size the body never sends allocates little under any limit.
func TestReadSizedRoom(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		size, limit int64
		room        int
	}{
		{testLimit, wideLimit, testLimit + 1}, {readHint, wideLimit, readHint + 1},
		{readHint + 1, wideLimit, readHint + 1}, {testLimit + 1, testLimit, bytes.MinRead},
		{math.MaxInt64, wideLimit, bytes.MinRead},
	} {
		got, err := ReadSized(strings.NewReader(atLimit), tc.size, tc.limit, errTooLarge)
		if err != nil || string(got) != atLimit || cap(got) != tc.room {
			t.Errorf("ReadSized(5 bytes, size %d, limit %d) = %q, %v in %d bytes, want 12345 in %d", tc.size, tc.limit,
				got, err, cap(got), tc.room)
		}
	}
}

// TestReadSized allocates once, for the room that a right size or an unknown one makes.
func TestReadSized(t *testing.T) {
	var r strings.Reader
	// One allocation: the room the declared size makes.
	assertAllocs(t, 1, func() {
		r.Reset(atLimit)
		if got, err := ReadSized(&r, testLimit, testLimit, errTooLarge); err != nil || string(got) != atLimit {
			t.Errorf("ReadSized = %q, %v, want 12345", got, err)
		}
	})
	// One allocation, the room an unknown size makes, and none for the refusal.
	assertAllocs(t, 1, func() {
		r.Reset(pastLimit)
		if got, err := ReadSized(&r, 0, testLimit, errTooLarge); got != nil || !errors.Is(err, errTooLarge) {
			t.Errorf("ReadSized(%s) = %q, %v, want no data and errTooLarge", pastLimit, got, err)
		}
	})
}

// TestReadSizedFailing refuses a body whose read fails with its last bytes, as
// oversized when the byte past the limit is among them, also when they end it. A
// failure that wraps io.EOF is one, since only io.EOF itself ends a body.
func TestReadSizedFailing(t *testing.T) {
	t.Parallel()
	cut := fmt.Errorf("test: cut: %w", io.EOF)
	for _, tc := range []struct {
		in            string
		failure, want error
	}{
		{atLimit, errRead, errRead}, {pastLimit, errRead, errTooLarge}, {pastLimit, io.EOF, errTooLarge},
		{atLimit, cut, cut},
	} {
		src := iotest.DataErrReader(io.MultiReader(strings.NewReader(tc.in), iotest.ErrReader(tc.failure)))
		if got, err := ReadSized(src, 0, testLimit, errTooLarge); got != nil || !errors.Is(err, tc.want) {
			t.Errorf("ReadSized(%s and %v) = %q, %v, want no data and %v", tc.in, tc.failure, got, err, tc.want)
		}
	}
}

func TestReadClose(t *testing.T) {
	t.Parallel()
	rc := &trackedBody{Reader: strings.NewReader(atLimit)}
	if got, err := ReadClose(rc, 0, testLimit, errTooLarge); err != nil || string(got) != atLimit || rc.closes != 1 {
		t.Fatalf("ReadClose = %q, %v after %d closes, want the body after 1", got, err, rc.closes)
	}
	tests := []struct {
		name string
		rc   *trackedBody
		want []error
	}{
		{"over limit", &trackedBody{Reader: strings.NewReader(pastLimit)}, []error{errTooLarge}},
		{"read failure", &trackedBody{Reader: iotest.ErrReader(errRead)}, []error{errRead}},
		{"close failure", &trackedBody{Reader: strings.NewReader(atLimit), err: errClose}, []error{errClose}},
		{"both", &trackedBody{Reader: iotest.ErrReader(errRead), err: errClose}, []error{errRead, errClose}},
	}
	for _, tc := range tests {
		got, err := ReadClose(tc.rc, 0, testLimit, errTooLarge)
		for _, want := range tc.want {
			if got != nil || !errors.Is(err, want) || tc.rc.closes != 1 {
				t.Errorf("%s: ReadClose = %q, %v after %d closes, want %v after 1", tc.name, got, err, tc.rc.closes,
					want)
			}
		}
	}
}

// TestJoinClose keeps the outcome of a read, building nothing, when the close
// succeeds, and joins the failure of a close that fails.
func TestJoinClose(t *testing.T) {
	assertAllocs(t, 0, func() {
		if err := joinClose(errTooLarge, nil); !errors.Is(err, errTooLarge) || err.Error() != errTooLarge.Error() {
			t.Fatalf("joinClose(errTooLarge, nil) = %v, want errTooLarge itself", err)
		}
	})
	if err := joinClose(nil, errSigner); !errors.Is(err, errSigner) ||
		err.Error() != "close body: test: signed by ..." {
		t.Fatalf("joinClose(nil, errSigner) = %v, want errSigner behind close body, without its quote", err)
	}
}

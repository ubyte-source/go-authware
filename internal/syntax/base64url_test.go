package syntax

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// prefix is the text AppendSegment appends to.
const prefix = " a text, longer than the 64 bytes that a cut might keep, to append to"

func FuzzAppendSegment(f *testing.F) {
	for _, s := range []string{
		"", "AA", "AB", "_-8", "A\nA", "AA==", "+/AA", "eyJhIjoxfQ", "A", "A\rA", "\nAA", "\rAA", "A A", "AA.", "AAAA!",
		"AA/", strings.Repeat("Aa0_", 17),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		lenient, err := base64.RawURLEncoding.DecodeString(s)
		want := err == nil && strings.Trim(s, alphabet) == "" && base64.RawURLEncoding.EncodeToString(lenient) == s
		got, ok := AppendSegment([]byte(prefix), s)
		if ok != want || (ok && !bytes.Equal(got, append([]byte(prefix), lenient...))) || (!ok &&
			string(got) != prefix) {
			t.Fatalf("AppendSegment(%q, %q) = %q, %v; want %q after it, %v", prefix, s, got, ok, lenient, want)
		}
	})
}

// TestAppendSegmentAllocs decodes a segment into the room that dst has: nothing is
// allocated.
func TestAppendSegmentAllocs(t *testing.T) {
	segment := base64.RawURLEncoding.EncodeToString([]byte(prefix))
	dst := make([]byte, 0, len(prefix))
	assertAllocs(t, 0, func() {
		if got, ok := AppendSegment(dst, segment); !ok || string(got) != prefix {
			t.Fatalf("AppendSegment = %q, %v, want %q", got, ok, prefix)
		}
	})
}

func BenchmarkAppendSegment(b *testing.B) {
	claims := `{"iss":"https://idp.example.com/tenant","sub":"a1b2c3d4-e5f6-7890-abcd-ef1234567890",` +
		`"aud":"api://orders","iat":1700000000,"nbf":1700000000,"exp":1700003600,"scope":"orders.read orders.write"}`
	segment := base64.RawURLEncoding.EncodeToString([]byte(claims))
	buf := make([]byte, 0, len(claims))
	if got, ok := AppendSegment(buf, segment); !ok || string(got) != claims {
		b.Fatalf("AppendSegment = %q, %v, want the claims", got, ok)
	}
	b.ReportAllocs()
	for b.Loop() {
		AppendSegment(buf, segment)
	}
}

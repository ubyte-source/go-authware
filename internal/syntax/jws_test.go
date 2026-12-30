package syntax

import (
	"strings"
	"testing"
)

func FuzzSplitJWS(f *testing.F) {
	for _, s := range []string{"h.p.s", "..", "h", "h.p", "h.p.s.x", "", "a b.!.", "....", "h.", "h.p.."} {
		f.Add(s)
	}
	for _, end := range []string{"/", "="} {
		odd := " \x01\xffA" + strings.Repeat("b", 64) + end
		f.Add(odd + "." + odd + "." + odd)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want, valid := JWS{}, false
		if parts := strings.Split(s, "."); len(parts) == 3 {
			want, valid = JWS{Header: parts[0], Payload: parts[1], Signature: parts[2]}, true
		}
		if got, ok := SplitJWS(s); got != want || ok != valid {
			t.Fatalf("SplitJWS(%q) = %+v, %t; want %+v, %t", s, got, ok, want, valid)
		}
	})
}

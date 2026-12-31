package authware

import (
	"fmt"
	"testing"

	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// TestAPIKeyConfigValidate accepts a key of 32 bytes that a header carries, and a
// header name that is a token; it names each problem of anything else.
func TestAPIKeyConfigValidate(t *testing.T) {
	const (
		short    = "authware: invalid config: API key is shorter than 32 bytes"
		unsent   = "authware: invalid config: API key is not a header value"
		noHeader = "authware: invalid config: API key header %q is not a valid header name"
	)
	for _, tc := range []struct {
		key, header string
		want        []string
	}{
		{testLongSecret, defaultKeyHeader, nil},
		{testLongSecret + " x", defaultKeyHeader, nil},
		{testLongSecret[1:], defaultKeyHeader, []string{short}},
		{"a\n", defaultKeyHeader, []string{short, unsent}},
		{" " + testLongSecret, defaultKeyHeader, []string{unsent}},
		{testLongSecret + " ", defaultKeyHeader, []string{unsent}},
		{testLongSecret + "\x01x", "X Key", []string{unsent, fmt.Sprintf(noHeader, "X Key")}},
		{"", "", []string{short, fmt.Sprintf(noHeader, "")}},
	} {
		p := problems.New(ErrInvalidConfig)
		(&APIKeyConfig{Key: secret.New(tc.key), Header: tc.header}).validate(p)
		if got := recorded(p); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("validate(%q, %q) = %v, want %v", tc.key, tc.header, got, tc.want)
		}
	}
}

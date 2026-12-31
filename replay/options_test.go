package replay

import (
	"errors"
	"testing"
	"time"
)

func TestNewVerifierConfigRejects(t *testing.T) {
	t.Parallel()
	for text, window := range map[string]time.Duration{
		"0s": 0, "-1s": -time.Second, "1.5s": 1500 * time.Millisecond,
		"1h0m1s": time.Hour + time.Second, "1193046h33m16s": (1<<32 + 300) * time.Second,
	} {
		c, err := newVerifierConfig([]VerifierOption{WithWindow(window)})
		want := "replay: invalid config: option out of range: window " + text
		if err == nil || !errors.Is(err, ErrInvalidOption) || err.Error() != want || c != (verifierConfig{}) {
			t.Errorf("newVerifierConfig(window %s) = %+v, %v, want %s", text, c, err, want)
		}
	}
}

// TestWithWindow admits a window of whole seconds from 1s to 1h, the last of the ones
// given, and skips a nil option.
func TestWithWindow(t *testing.T) {
	t.Parallel()
	for _, d := range []time.Duration{time.Second, 90 * time.Second, time.Hour} {
		c, err := newVerifierConfig([]VerifierOption{WithWindow(time.Minute), nil, WithWindow(d), nil})
		if err != nil || c.window != d {
			t.Errorf("window of 1m, nil, %v and nil = %v, %v, want %v", d, c.window, err, d)
		}
	}
}

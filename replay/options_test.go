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
		"1h0m1s": time.Hour + time.Second,
	} {
		c, err := newVerifierConfig([]VerifierOption{WithWindow(window)})
		want := "replay: invalid config: option out of range: window " + text
		if err == nil || !errors.Is(err, ErrInvalidOption) || err.Error() != want || c != (verifierConfig{}) {
			t.Errorf("newVerifierConfig(window %s) = %+v, %v, want %s", text, c, err, want)
		}
	}
}

// TestNewVerifierConfigNilOption skips a nil option and applies the others in order.
func TestNewVerifierConfigNilOption(t *testing.T) {
	t.Parallel()
	c, err := newVerifierConfig([]VerifierOption{WithWindow(time.Hour), nil, WithWindow(time.Minute), nil})
	if err != nil || c.window != time.Minute {
		t.Fatalf("newVerifierConfig(1h, nil, 1m, nil) = window %v, %v, want 1m", c.window, err)
	}
}

func TestWithWindow(t *testing.T) {
	t.Parallel()
	for _, d := range []time.Duration{time.Second, 90 * time.Second, time.Hour} {
		c, err := newVerifierConfig([]VerifierOption{WithWindow(d)})
		if err != nil || c.window != d {
			t.Errorf("WithWindow(%v) = window %v, %v, want the window", d, c.window, err)
		}
	}
}

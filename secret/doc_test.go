package secret

import (
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// allocRuns is how many runs assertAllocs averages.
const allocRuns = 100

// raceEnabled reports whether the test binary runs the race detector.
func raceEnabled() bool {
	info, _ := debug.ReadBuildInfo()
	return info != nil &&
		slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: strconv.FormatBool(true)})
}

// assertAllocs fails t unless f allocates want times per run, averaged over
// allocRuns runs. The race detector changes allocation counts and drops pooled
// items, so under it f runs once, unchecked.
func assertAllocs(t *testing.T, want float64, f func()) {
	t.Helper()
	if raceEnabled() {
		f()
		return
	}
	if got := testing.AllocsPerRun(allocRuns, f); got != want {
		t.Errorf("allocs per run = %.0f, want %.0f", got, want)
	}
}

// oddText is a text that a trim, a change of case, a repair of its UTF-8, a dropped
// control byte and a cut at 64 bytes all alter; a test ends it in "/" or in "=".
const oddText = " \x01\xffOdd bytes, and more of them than the 64 that a cut might keep of a text"

// near returns texts that only a loose comparison takes for s: s and its first letter
// in upper case, then s a byte shorter or longer and with a space at either end.
func near(s string) []string {
	folded := strings.ToUpper(s)
	return []string{folded, folded[:1] + s[1:], s[1:], s[:len(s)-1], "x" + s, s + "x", " " + s, s + " ", s + "/",
		s + "=", s + "\x01"}
}

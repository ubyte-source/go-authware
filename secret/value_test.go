package secret

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
)

// plain is a secret, and wantMask the text a non-zero Value renders as.
const (
	plain    = "hunter2-secret"
	wantMask = "***"
)

type holder struct {
	Exported Value
	hidden   Value
}

func TestNew(t *testing.T) {
	t.Parallel()
	for _, text := range []string{plain, " ", "\u00e9", oddText + "/", oddText + "="} {
		if v := New(text); v.Reveal() != text || v.IsZero() || v.Len() != len(text) {
			t.Fatalf("New(%q) = Reveal %q, IsZero %v, Len %d, want the secret, false, its %d bytes", text, v.Reveal(),
				v.IsZero(), v.Len(), len(text))
		}
	}
	for _, empty := range []Value{New(""), {}} {
		if empty.Reveal() != "" || !empty.IsZero() || empty.Len() != 0 {
			t.Fatalf("empty value = Reveal %q, IsZero %v, Len %d, want empty, true, 0",
				empty.Reveal(), empty.IsZero(), empty.Len())
		}
	}
}

func TestValueIncomparable(t *testing.T) {
	t.Parallel()
	if reflect.TypeFor[Value]().Comparable() {
		t.Fatal(`Value godoc: "Values are not comparable": reflect.Type.Comparable = true, want false`)
	}
}

// TestValueFormat prints no secret wherever a Value stands, and a Value as its mask or,
// for the verbs that fmt keeps from Format, as its type or the address it holds.
func TestValueFormat(t *testing.T) {
	t.Parallel()
	const kept = "%%!%c(secret.Value={[] %p})"
	v := New(plain)
	h, address := holder{Exported: v, hidden: v}, reflect.ValueOf(v).FieldByName("p").UnsafePointer()
	texts := map[string]string{
		"%T": "secret.Value", "%p": fmt.Sprintf(kept, 'p', address), "%w": fmt.Sprintf(kept, 'w', address),
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10s", "%-8v"} {
		texts[verb] = wantMask
	}
	for verb, want := range texts {
		for _, arg := range []any{v, &v, h, &h, []Value{v}, map[string]Value{"k": v}} {
			out := fmt.Sprintf(verb, arg)
			if strings.Contains(out, plain) || strings.Contains(out, fmt.Sprintf("%x", plain)) {
				t.Errorf("Sprintf(%s, %T) = %s, want no secret", verb, arg, out)
			}
		}
		if out := fmt.Sprintf(verb, v); out != want {
			t.Errorf("Sprintf(%s) = %q, want %q", verb, out, want)
		}
	}
	if out := fmt.Sprintf("[%v]", Value{}); out != "[]" {
		t.Errorf("Sprintf([%%v], Value{}) = %q, want []", out)
	}
}

// TestValueString gives the mask of a secret, however short, and nothing for the zero
// Value, as text, as Go syntax and as the string of a log record.
func TestValueString(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{plain: wantMask, "k": wantMask, "": ""} {
		v := New(text)
		logged := slog.AnyValue(v).Resolve()
		if v.String() != want || v.GoString() != want || !logged.Equal(slog.StringValue(want)) {
			t.Errorf("New(%q) = String %q, GoString %q and in a record %v %q, want the string %q", text, v.String(),
				v.GoString(), logged.Kind(), logged, want)
		}
	}
}

// TestValueMarshalTextEncodesJSON writes to JSON a field and a pointer as a string, the
// mask or an empty one, after a caller wrote into a text it got.
func TestValueMarshalTextEncodesJSON(t *testing.T) {
	t.Parallel()
	token := New(plain)
	if text, err := token.MarshalText(); err != nil || copy(text, plain) != len(wantMask) {
		t.Fatalf("MarshalText = %q, %v, want the %d bytes of the mask", text, err, len(wantMask))
	}
	out, err := json.Marshal(struct {
		Token Value  `json:"token"`
		Empty Value  `json:"empty"`
		Ptr   *Value `json:"ptr"`
	}{Token: token, Ptr: &Value{}})
	if err != nil {
		t.Fatalf("Marshal = %v, want JSON", err)
	}
	if want := `{"token":"***","empty":"","ptr":""}`; string(out) != want {
		t.Fatalf("json = %s, want %s", out, want)
	}
}

func TestValueEqual(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b  string
		equal bool
	}{
		{oddText + "/", oddText + "/", true},
		{oddText + "=", oddText + "=", true},
		{"", "", true},
		{plain, "hunter3-secret", false},
		{plain, "", false},
		{"", plain, false},
	}
	for _, tc := range cases {
		if got := New(tc.a).Equal(New(tc.b)); got != tc.equal {
			t.Fatalf("Equal(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.equal)
		}
	}
	for _, other := range near(plain) {
		if New(plain).Equal(New(other)) {
			t.Errorf("Equal(%q, %q) = true, want false", plain, other)
		}
	}
}

func ExampleNew() {
	token := New("s3cr3t")
	fmt.Println(token, token.Len(), token.Reveal())
	slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})).Info("call", slog.Any("token", token))
	// Output:
	// *** 6 s3cr3t
	// level=INFO msg=call token=***
}

// tokenBytes is the length of a typical access token.
const tokenBytes = 1024

// TestValueAllocs reads and compares secrets as long as an access token:
// Reveal returns the stored string and Equal compares in place.
func TestValueAllocs(t *testing.T) {
	token := strings.Repeat("k", tokenBytes)
	v, same := New(token), New(token)
	assertAllocs(t, 0, func() {
		if len(v.Reveal()) != tokenBytes {
			t.Fatalf("Reveal = %d bytes, want %d", len(v.Reveal()), tokenBytes)
		}
	})
	assertAllocs(t, 0, func() {
		if !v.Equal(same) {
			t.Fatal("Equal(same text) = false, want true")
		}
	})
}

// benchValue benchmarks read after checking that it returns want.
func benchValue[T comparable](b *testing.B, name string, read func() T, want T) {
	b.Helper()
	b.Run(name, func(b *testing.B) {
		if got := read(); got != want {
			b.Fatalf("%s of a %d-byte secret = %v, want %v", name, tokenBytes, got, want)
		}
		b.ReportAllocs()
		for b.Loop() {
			read()
		}
	})
}

func BenchmarkValue(b *testing.B) {
	token := strings.Repeat("k", tokenBytes)
	v, same := New(token), New(token)
	benchValue(b, "Reveal", v.Reveal, token)
	benchValue(b, "Equal", func() bool { return v.Equal(same) }, true)
}

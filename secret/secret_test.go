package secret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/ubyte-source/go-authware/v2/internal/jsonobj"
)

const (
	keyDB      = "db"
	valDB      = " line 1\nline 2\n"
	valAlpha   = "alpha"
	valDefault = "default"
)

// A tenant of the resolver test, the shift of the 1 MiB file limit, the key of a
// password, the mode of the files the tests write and of one that all may read.
const (
	tenantA     = "a-1"
	mibShift    = 20
	keyPassword = "db_password"
	privateMode = 0o600
	sharedMode  = 0o644
)

func writeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.json")
	if err := os.WriteFile(path, []byte(body), privateMode); err != nil {
		t.Fatalf("WriteFile = %v, want nil", err)
	}
	return path
}

func mustSecret(t *testing.T, p Provider, key string) string {
	t.Helper()
	v, err := p.Secret(t.Context(), key)
	if err != nil {
		t.Fatalf("Secret(%q) = %v, want a value", key, err)
	}
	return v.Reveal()
}

func TestStatic(t *testing.T) {
	t.Parallel()
	src := map[string]string{keyDB: valDB, oddText + `"/`: oddText + "=", oddText + "=": oddText + "/"}
	p, stored := Static(src), maps.Clone(src)
	src[keyDB] = "mutated"
	for key, want := range stored {
		if got := mustSecret(t, p, key); got != want {
			t.Errorf("Secret(%q) = %q, want %q: Static copies its map", key, got, want)
		}
	}
	for _, key := range near(keyDB) {
		if v, err := p.Secret(t.Context(), key); !errors.Is(err, ErrNotFound) {
			t.Errorf("Secret(%q) = %q, %v, want ErrNotFound", key, v.Reveal(), err)
		}
	}
	const want = `secret: not found: "db"`
	if _, err := Static(nil).Secret(t.Context(), keyDB); !errors.Is(err, ErrNotFound) || err.Error() != want {
		t.Fatalf("Static(nil).Secret = %v, want ErrNotFound reading %s", err, want)
	}
	if v, err := Static(map[string]string{keyDB: ""}).Secret(t.Context(), keyDB); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty value = %v, %v; want ErrNotFound", v, err)
	}
}

func TestEnv(t *testing.T) {
	p := Env("myapp_")
	for _, want := range []string{valDB, oddText + "/", oddText + "="} {
		t.Setenv("MYAPP_DB_PASSWORD", want)
		if got := mustSecret(t, p, keyPassword); got != want {
			t.Fatalf("Env(myapp_).Secret(db_password) = %q, want %q, the variable at the call", got, want)
		}
	}
	for prefix, key := range map[string]string{"": "raw.key-1", oddText + "/": oddText + "/"} {
		t.Setenv(strings.ToUpper(prefix+key), "raw")
		if got := mustSecret(t, Env(prefix), key); got != "raw" {
			t.Fatalf("Env(%q).Secret(%q) = %q, want raw", prefix, key, got)
		}
	}
	if _, err := Env("ABSENT_PREFIX_").Secret(t.Context(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Secret(nope) = %v, want ErrNotFound", err)
	}
	t.Setenv("MYAPP_EMPTY", "")
	const want = `secret: not found: env "MYAPP_EMPTY"`
	if v, err := p.Secret(t.Context(), "empty"); !errors.Is(err, ErrNotFound) || err.Error() != want {
		t.Fatalf("empty variable = %v, %v; want ErrNotFound reading %s", v, err, want)
	}
}

// TestDecodeSecretsCopies holds no view of the document: every name and
// value, escaped or not, lives outside it.
func TestDecodeSecretsCopies(t *testing.T) {
	t.Parallel()
	doc := `{"plain":"value-1","esc\u0061ped":"v\u0061lue-2"}`
	p, err := decodeSecrets(doc, ErrInvalidFile)
	if err != nil {
		t.Fatalf("decodeSecrets = %v, want a provider", err)
	}
	start := reflect.ValueOf(doc).Pointer()
	inside := func(s string) bool { return reflect.ValueOf(s).Pointer()-start < uintptr(len(doc)) }
	held, ok := p.(staticProvider)
	if !ok || len(held) != 2 {
		t.Fatalf("decodeSecrets = %T %v, want two secrets", p, p)
	}
	for name, v := range held {
		if inside(name) || inside(v.Reveal()) {
			t.Errorf("secret %q is a view of the document, want a copy", name)
		}
	}
}

// TestFileCleansPath opens filepath.Clean(path), here a link to a file, as Kubernetes
// mounts a secret.
func TestFileCleansPath(t *testing.T) {
	t.Parallel()
	file := writeFile(t, `{"db":" line 1\nline 2\n"}`)
	link := file + "\x01="
	if err := os.Symlink(file, link); err != nil {
		t.Fatalf("Symlink = %v, want nil", err)
	}
	p, err := File(link + "/")
	if held, ok := p.(staticProvider); err != nil || !ok || len(held) != 1 || held[keyDB].Reveal() != valDB {
		t.Fatalf("File(%q) = %v, %v; want the secrets of the file at filepath.Clean(path)", link+"/", p, err)
	}
	absent := filepath.Dir(file) + "/./absent.json "
	p, err = File(absent)
	if want := "secret: invalid file: open " + filepath.Clean(absent) + ": no such file or directory"; p != nil ||
		!errors.Is(err, fs.ErrNotExist) || !errors.Is(err, ErrInvalidFile) || err.Error() != want {
		t.Fatalf("File(%q) = %v, %v; want %s", absent, p, err, want)
	}
}

// TestFileRefusesSpecialFiles refuses a directory, a device, a named pipe and a
// socket; the open of a pipe without a writer blocks nothing.
func TestFileRefusesSpecialFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fifo, sock := filepath.Join(dir, "secrets.fifo"), filepath.Join(dir, "secrets.sock")
	if err := syscall.Mkfifo(fifo, privateMode); err != nil {
		t.Fatalf("Mkfifo = %v, want nil", err)
	}
	if err := syscall.Mknod(sock, syscall.S_IFSOCK|privateMode, 0); err != nil {
		t.Fatalf("Mknod = %v, want nil", err)
	}
	for _, tc := range []struct {
		path  string
		cause error // the failure of the open, kept beside the refusal; nil when it opens
	}{{dir, nil}, {os.DevNull, nil}, {fifo, nil}, {sock, syscall.ENXIO}} {
		p, err := File(tc.path)
		want := `secret: invalid file "` + tc.path + `": not a regular file`
		if tc.cause != nil {
			want += ": open " + tc.path + ": " + tc.cause.Error()
		}
		if p != nil || !errors.Is(err, ErrInvalidFile) || err.Error() != want ||
			tc.cause != nil && !errors.Is(err, tc.cause) {
			t.Errorf("File(%s) = %v, %v; want %s", tc.path, p, err, want)
		}
	}
}

// TestFileInvalid refuses a file that is no object of strings, with the reason, and not
// one without secrets.
func TestFileInvalid(t *testing.T) {
	t.Parallel()
	empty, err := File(writeFile(t, "{}"))
	if held, ok := empty.(staticProvider); err != nil || !ok || len(held) != 0 {
		t.Fatalf("File({}) = %v, %v, want a provider without secrets", empty, err)
	}
	for body, reason := range map[string]string{
		`{"db":42}`:           `db is not a string`,
		`{"db":"a","db":"b"}`: `not one UTF-8 JSON object nested at most 32 deep in which no object repeats a name`,
	} {
		path := writeFile(t, body)
		_, err := File(path)
		if want := `secret: invalid file "` + path + `": ` + reason; err == nil || err.Error() != want {
			t.Fatalf("File(%q) err = %v, want %s", body, err, want)
		}
		if !errors.Is(err, ErrInvalidFile) {
			t.Fatalf("File(%q) err = %v, want ErrInvalidFile", body, err)
		}
	}
}

var (
	// errInvalid is the error decodeFile wraps in the tests.
	errInvalid = errors.New("test: invalid")
	// errStat and errClose are the failures of a statFailure.
	errStat  = errors.New("test: stat failed")
	errClose = errors.New("test: close failed")
)

// closeFailure is a file that fails its close, and statFailure one that fails its Stat
// as well.
type (
	closeFailure struct{ fs.File }
	statFailure  struct{ closeFailure }
)

func (closeFailure) Close() error { return errClose }

func (statFailure) Stat() (fs.FileInfo, error) { return nil, errStat }

// opened opens data as a secrets file that all may read.
func opened(t *testing.T, data string) fs.File {
	t.Helper()
	const name = "secrets.json"
	f, err := fstest.MapFS{name: {Data: []byte(data), Mode: sharedMode}}.Open(name)
	if err != nil {
		t.Fatalf("Open = %v, want a file", err)
	}
	return f
}

func TestDecodeFileLimit(t *testing.T) {
	t.Parallel()
	const head, tail = `{"db":"`, `"}`
	for size, large := range map[int]bool{1 << mibShift: false, 1<<mibShift + 1: true} {
		p, err := decodeFile(opened(t, head+strings.Repeat("x", size-len(head)-len(tail))+tail), errInvalid)
		if large != (p == nil) || large != errors.Is(err, errInvalid) ||
			large != (err != nil && err.Error() == errInvalid.Error()+": file too large") {
			t.Errorf("file of %d bytes: decodeFile = %v, %v; want it refused as too large: %t", size, p, err, large)
		}
	}
}

func TestDecodeFileCloseFailure(t *testing.T) {
	t.Parallel()
	p, err := decodeFile(closeFailure{opened(t, `{"db":"x"}`)}, errInvalid)
	if p != nil || !errors.Is(err, errClose) || !errors.Is(err, errInvalid) {
		t.Fatalf("decodeFile = %v, %v; want errClose behind errInvalid", p, err)
	}
}

// roomFile reads text, and notes how many bytes the first read has room for.
type roomFile struct {
	fs.File

	text string
	room int
}

func (f *roomFile) Read(p []byte) (int, error) {
	if f.room == 0 {
		f.room = len(p)
	}
	n := copy(p, f.text)
	f.text = f.text[n:]
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

// TestDecodeFileRoom makes room for the size of a file, and a byte more, before it
// reads the file.
func TestDecodeFileRoom(t *testing.T) {
	t.Parallel()
	const head, tail, size = `{"db":"`, `"}`, 4 << 10
	text := head + strings.Repeat("x", size-len(head)-len(tail)) + tail
	f := &roomFile{File: opened(t, text), text: text}
	if _, err := decodeFile(f, errInvalid); err != nil || f.room != size+1 {
		t.Fatalf("decodeFile of %d bytes = %v with room for %d, want nil with room for one more", size, err, f.room)
	}
}

func TestDecodeFileStatFailure(t *testing.T) {
	t.Parallel()
	p, err := decodeFile(statFailure{closeFailure{opened(t, `{"db":"x"}`)}}, errInvalid)
	if p != nil || !errors.Is(err, errStat) || !errors.Is(err, errClose) || !errors.Is(err, errInvalid) {
		t.Fatalf("decodeFile = %v, %v; want errStat and errClose behind errInvalid", p, err)
	}
}

// referenceFile decodes data with encoding/json when it is within the limit and the
// strict walker accepts it; false when data must be refused, a null member included.
func referenceFile(data string) (map[string]string, bool) {
	if len(data) > 1<<mibShift || jsonobj.Iterate(data, errInvalid, func(_, _ string) error { return nil }) != nil {
		return nil, false
	}
	var members map[string]*string
	if json.Unmarshal([]byte(data), &members) != nil || members == nil {
		return nil, false
	}
	want := make(map[string]string, len(members))
	for name, v := range members {
		if v == nil {
			return nil, false
		}
		if *v != "" {
			want[name] = *v
		}
	}
	return want, true
}

func FuzzDecodeFile(f *testing.F) {
	// The start of a JSON string that a trim, a dropped control byte, a change of case and
	// a cut at 64 bytes all alter.
	const odd = `" \u0001Odd bytes, and more of them than the 64 that a cut might keep of a text`
	for _, s := range []string{
		`{` + odd + `/":` + odd + `=",` + odd + `=":` + odd + `/"}`,
		`{"db":"p4ss","api":"k\u00e9y"}`, `{"db":""}`, `{"db":42}`, `{"db":"a","db":"b"}`, `{"\ud800":"x"}`,
		`{"db":"\ud800"}`, `{"db":"\udc00\ud800"}`, `{"db":"\ud83d\ude00"}`, `{"db":"\\ud800"}`,
		"{\n \"db\": \"p4ss\",\n \"api\\u005fkey\": \"k\",\n \"c\": \"3\",\n \"d\": \"4\",\n \"e\": \"5\"\n}\n",
		`{"db":{"n":"x"}}`, `{}`, `[]`, `{"db":"x"} {}`, `{"db":null}`, " \n{\" s\\\"p \":\" s \"}\n",
		``, ` `, `null`, `42`, `"db"`, `["db"]`, `{"db":`, `{"db":"x`, `{"db":"x"`, `{"db":"x",`, `{"db":"x",}`,
		`{"db":"x" "a":"y"}`, `{"db":"x"}{}`, `{"db":"x"}}`, `{"db":"x"} t`, `{"db":["x"]}`, `{"db":"\x"}`,
		"{\"db\":\"\t\"}", "{\"\t\":\"x\"}", `{"db":"a","d\u0062":"b"}`, `{"db":true}`, "\ufeff{\"db\":\"x\"}",
	} {
		f.Add(s)
	}
	f.Fuzz(checkDecodeFile)
}

// checkDecodeFile fails unless decodeFile agrees with the reference on data.
func checkDecodeFile(t *testing.T, data string) {
	got, err := decodeFile(opened(t, data), errInvalid)
	want, accept := referenceFile(data)
	if err != nil {
		if got != nil || !errors.Is(err, errInvalid) || accept {
			t.Fatalf("decodeFile(%q) = %v, %v; want %q", data, got, err, want)
		}
		return
	}
	held, ok := got.(staticProvider)
	revealed := func(v Value, s string) bool { return v.Reveal() == s }
	if !accept || !ok || !maps.EqualFunc(held, want, revealed) {
		t.Fatalf("decodeFile(%q) = %v, want %q (%v)", data, got, want, accept)
	}
}

// TestMapResolver resolves the tenants of a copy of its map, all at once.
func TestMapResolver(t *testing.T) {
	t.Parallel()
	src := map[string]Provider{
		tenantA: Static(map[string]string{keyDB: valAlpha}),
		oddText: Static(map[string]string{keyDB: "beta"}),
		"":      Static(map[string]string{keyDB: "none"}),
		"nil":   nil,
	}
	env := Env("SECRET_TEST_")
	if r := MapResolver(src, env); r.For("zzz") != env || mustSecret(t, r.For(tenantA), keyDB) != valAlpha ||
		MapResolver(nil, env).For("zzz") != env {
		t.Errorf("For(zzz) = %v, want the fallback %v, and that alone for a tenant without a provider", r.For("zzz"),
			env)
	}
	withFallback := MapResolver(src, Static(map[string]string{keyDB: valDefault}))
	strict := MapResolver(src, nil)
	delete(src, tenantA)
	var wg sync.WaitGroup
	for tenant, want := range map[string]string{
		tenantA: valAlpha, oddText: "beta", "": "none", "zzz": valDefault, "nil": valDefault,
	} {
		wg.Go(func() {
			if v, err := withFallback.For(tenant).Secret(t.Context(), keyDB); err != nil || v.Reveal() != want {
				t.Errorf("For(%q) = %q, %v, want %q", tenant, v.Reveal(), err, want)
			}
		})
	}
	wg.Wait()
	if got := mustSecret(t, strict.For(tenantA), keyDB); got != valAlpha {
		t.Fatalf("strict For(a) = %q, want %q", got, valAlpha)
	}
	for _, tenant := range append(near(tenantA), "nil") {
		if v, err := strict.For(tenant).Secret(t.Context(), keyDB); !errors.Is(err, ErrNotFound) {
			t.Errorf("strict For(%q) = %q, %v, want ErrNotFound", tenant, v.Reveal(), err)
		}
	}
}

func ExampleStatic() {
	ctx := context.Background()
	p := Static(map[string]string{"db_password": "p4ss"})
	v, err := p.Secret(ctx, "db_password")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(v, v.Reveal())
	// Output: *** p4ss
}

func ExampleMapResolver() {
	ctx, name := context.Background(), keyPassword
	alphaSecrets, defaults := map[string]string{name: valAlpha}, map[string]string{name: "default"}
	r := MapResolver(map[string]Provider{
		"alpha": Static(alphaSecrets),
		"beta":  Env("BETA_"),
	}, Static(defaults))
	tenantID := "alpha"
	v, err := r.For(tenantID).Secret(ctx, name)
	if err != nil {
		fmt.Println(err)
		return
	}
	other, err := r.For("unknown").Secret(ctx, name)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(v.Reveal(), other.Reveal())
	// Output: alpha default
}

// ExampleEnv reads the key db_password from EXAMPLE_DB_PASSWORD at each call.
func ExampleEnv() {
	const name = "EXAMPLE_DB_PASSWORD"
	if err := os.Setenv(name, "p4ss"); err != nil {
		fmt.Println(err)
		return
	}
	defer func() {
		if err := os.Unsetenv(name); err != nil {
			fmt.Println(err)
		}
	}()
	p := Env("example_")
	v, err := p.Secret(context.Background(), keyPassword)
	fmt.Println(v, v.Reveal(), err)
	_, err = p.Secret(context.Background(), "api_key")
	fmt.Println(err)
	// Output:
	// *** p4ss <nil>
	// secret: not found: env "EXAMPLE_API_KEY"
}

// ExampleFile reads a secrets file once; an empty member counts as absent.
func ExampleFile() {
	dir, err := os.MkdirTemp("", "secret-example")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			fmt.Println(rmErr)
		}
	}()
	path := filepath.Join(dir, "secrets.json")
	if err = os.WriteFile(path, []byte(`{"db_password":"p4ss","api_key":""}`), privateMode); err != nil {
		fmt.Println(err)
		return
	}
	p, err := File(path)
	if err != nil {
		fmt.Println(err)
		return
	}
	v, err := p.Secret(context.Background(), keyPassword)
	fmt.Println(v.Reveal(), err)
	_, err = p.Secret(context.Background(), "api_key")
	fmt.Println(errors.Is(err, ErrNotFound))
	_, err = File(filepath.Join(dir, "absent.json"))
	fmt.Println(errors.Is(err, ErrInvalidFile), errors.Is(err, fs.ErrNotExist))
	// Output: p4ss <nil>
	// true
	// true true
}

package cred

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// The common names of the key pairs the tests write, and the names of their files.
const (
	certA    = "a"
	certB    = "b"
	certName = "\x01cert.pem "
	keyName  = "\x01key.pem="
)

// writeKeyPair writes a fresh self-signed certificate for the host cn and its key into
// dir and returns their paths.
func writeKeyPair(t *testing.T, dir, cn string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey = %v, want a key", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate = %v, want a certificate", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey = %v, want DER", err)
	}
	certFile, keyFile = filepath.Join(dir, certName), filepath.Join(dir, keyName)
	writeFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certFile, keyFile
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile(%s) = %v, want nil", path, err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
	if err != nil {
		t.Fatalf("ReadFile(%s) = %v, want its bytes", path, err)
	}
	return data
}

func commonName(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate = %v, want the leaf", err)
	}
	return leaf.Subject.CommonName
}

func TestLoadClientTLS(t *testing.T) {
	certFile, keyFile := writeKeyPair(t, t.TempDir(), certA)
	writeFile(t, certFile, bytes.Repeat(readFile(t, certFile), 2)) // a chain of two
	cfg, err := LoadClientTLS(&ClientTLSConfig{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("LoadClientTLS = %v, want a config", err)
	}
	if len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) != 2 || cfg.RootCAs != nil ||
		cfg.MinVersion != tls.VersionTLS12 || cfg.GetClientCertificate != nil {
		t.Fatalf("config = %+v, want the pair with its chain, the system roots and TLS 1.2 without reloads", cfg)
	}
}

func TestLoadClientTLSCleansCAFile(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeKeyPair(t, dir, certA)
	want := x509.NewCertPool()
	if !want.AppendCertsFromPEM(readFile(t, certFile)) {
		t.Fatalf("AppendCertsFromPEM(%s) = false, want PEM certificates", certFile)
	}
	cfg, err := LoadClientTLS(&ClientTLSConfig{CertFile: certFile, KeyFile: keyFile, CAFile: certFile + "/"})
	if err != nil || cfg.RootCAs == nil || !cfg.RootCAs.Equal(want) {
		t.Fatalf("CAFile %s/: %+v, %v; want the roots of the file at filepath.Clean(CAFile)", certFile, cfg, err)
	}
	missing := dir + "/./none"
	_, err = LoadClientTLS(&ClientTLSConfig{CertFile: certFile, KeyFile: keyFile, CAFile: missing})
	refusal := invalidConfig("read CA file: open " + filepath.Clean(missing) + ": " + syscall.ENOENT.Error())
	if !errors.Is(err, ErrInvalidConfig) || !errors.Is(err, fs.ErrNotExist) || err.Error() != refusal {
		t.Fatalf("CAFile %s: %v; want ErrInvalidConfig and fs.ErrNotExist in %s", missing, err, refusal)
	}
}

func TestClientTLSConfigValidate(t *testing.T) {
	if err := (*ClientTLSConfig)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	dir := t.TempDir()
	certFile, keyFile := writeKeyPair(t, dir, certA)
	if err := (&ClientTLSConfig{CertFile: certFile, KeyFile: keyFile, CAFile: certFile}).Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	missing := filepath.Join(dir, "none")
	bad := &ClientTLSConfig{CertFile: missing, KeyFile: keyFile, CAFile: keyFile, Interval: -time.Nanosecond}
	cfg, err := LoadClientTLS(bad)
	for _, want := range []error{ErrInvalidKeyPair, fs.ErrNotExist, ErrEmptyCAFile} {
		if cfg != nil || !errors.Is(err, want) {
			t.Errorf("LoadClientTLS = %v, %v, want %v among the problems", cfg, err, want)
		}
	}
	checkProblems(t, err, bad.Validate(), "reload interval is negative",
		"invalid key pair: open "+missing+": "+syscall.ENOENT.Error(), "CA file holds no certificate")
}

func TestLoadClientTLSErrors(t *testing.T) {
	certFile, keyFile := writeKeyPair(t, t.TempDir(), certA)
	for _, tc := range []struct {
		name      string
		tlsConfig *ClientTLSConfig
		want      error
	}{
		{"nil config", nil, ErrInvalidConfig},
		{"interval", &ClientTLSConfig{CertFile: certFile, KeyFile: keyFile, Interval: -time.Second}, ErrInvalidConfig},
		{"no key", &ClientTLSConfig{CertFile: certFile, KeyFile: certFile}, ErrInvalidKeyPair},
		{"roots alone", &ClientTLSConfig{CAFile: certFile}, ErrInvalidKeyPair},
	} {
		if cfg, err := LoadClientTLS(tc.tlsConfig); cfg != nil || !errors.Is(err, tc.want) {
			t.Errorf("%s: LoadClientTLS = %v, %v; want %v", tc.name, cfg, err, tc.want)
		}
	}
}

// TestLoadClientTLSReload serves the pair it loaded for one interval, and the pair of
// the files, new or the same, read once for several handshakes at once, from the first
// after each, whatever becomes of the settings it was given.
func TestLoadClientTLSReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = time.Hour + time.Nanosecond
		dir := t.TempDir()
		certFile, keyFile := writeKeyPair(t, dir, certA)
		var logs strings.Builder
		settings := &ClientTLSConfig{ErrorLog: slog.New(slog.NewTextHandler(&logs, nil)), CertFile: certFile,
			KeyFile: keyFile, CAFile: certFile, Interval: interval}
		cfg, err := LoadClientTLS(settings)
		if err != nil || cfg.Certificates != nil || cfg.RootCAs == nil || cfg.MinVersion != tls.VersionTLS12 {
			t.Fatalf("LoadClientTLS = %+v, %v, want the roots and TLS 1.2 without a static pair", cfg, err)
		}
		*settings = ClientTLSConfig{}
		rounds := []struct {
			written, want string
			wait          time.Duration
		}{
			{certB, certA, interval - time.Nanosecond}, {certB, certB, time.Nanosecond},
			{"c", certB, interval - time.Nanosecond}, {"c", "c", time.Nanosecond}, {"", "c", interval},
		}
		for i, tc := range append(rounds, slices.Repeat(rounds[len(rounds)-1:], 16)...) {
			if tc.written != "" {
				writeKeyPair(t, dir, tc.written)
			}
			time.Sleep(tc.wait)
			shareReading(t, cfg, tc.want)
			synctest.Wait()
			if logs.Len() != 0 {
				t.Fatalf("handshake %d logged %q, want nothing", i, logs.String())
			}
		}
	})
}

// shareReading makes several handshakes at once with cfg, which all get one reading of
// the pair named want.
func shareReading(t *testing.T, cfg *tls.Config, want string) {
	t.Helper()
	var first atomic.Pointer[tls.Certificate]
	atOnce(func() {
		cert, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
		first.CompareAndSwap(nil, cert)
		if err != nil || commonName(t, cert) != want || cert != first.Load() {
			t.Errorf("handshakes at once served %v, %v, want %s, the same for all", cert, err, want)
		}
	})
}

// TestLoadClientTLSReloadFailure serves the pair before a failed reload for another
// interval, and logs each failure when it has a log.
func TestLoadClientTLSReloadFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = time.Second + time.Nanosecond
		dir := t.TempDir()
		certFile, keyFile := writeKeyPair(t, dir, certA)
		var logs strings.Builder
		sourced := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{AddSource: true}))
		for _, errorLog := range []*slog.Logger{nil, sourced} {
			cfg, err := LoadClientTLS(&ClientTLSConfig{
				ErrorLog: errorLog, CertFile: certFile, KeyFile: keyFile, Interval: interval,
			})
			if err != nil {
				t.Fatalf("LoadClientTLS = %v, want a config", err)
			}
			writeFile(t, keyFile, []byte("garbage"))
			time.Sleep(3 * time.Minute)
			for wait, want := range []string{certA, certA, certA, certB} {
				cert, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
				if err != nil || commonName(t, cert) != want {
					t.Fatalf("handshake %d from a failed reload on served %v, %v, want %s", wait, cert, err, want)
				}
				if wait > 0 {
					writeKeyPair(t, dir, certB)
				}
				time.Sleep([]time.Duration{interval, interval - time.Nanosecond, time.Nanosecond, 0}[wait])
			}
			certFile, keyFile = writeKeyPair(t, dir, certA)
		}
		want := regexp.MustCompile(`level=WARN source=\S+/mtls\.go:\d+ msg="cred: key pair reload failed" ` +
			`error="cred: invalid config: invalid key pair: `)
		synctest.Wait()
		if len(want.FindAllString(logs.String(), -1)) != 2 {
			t.Fatalf("logged %q, want %s for each of two failures", logs.String(), want)
		}
	})
}

// TestLoadClientTLSReloadFailureAsks has the log of a program make a handshake for each
// record with the config that logs to it: a line of the program has the pair before the
// failed reload at once, and so has the record of a failure, which reloads nothing.
func TestLoadClientTLSReloadFailureAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certFile, keyFile := writeKeyPair(t, t.TempDir(), certA)
		var cfg *tls.Config
		handshakes := 0
		logger := askingLog(4, func() {
			handshakes++
			if cert, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil ||
				commonName(t, cert) != certA {
				t.Errorf("handshake %d served %v, %v, want %s", handshakes, cert, err, certA)
			}
		})
		cfg, err := LoadClientTLS(&ClientTLSConfig{
			ErrorLog: logger, CertFile: certFile, KeyFile: keyFile, Interval: time.Hour,
		})
		if err != nil {
			t.Fatalf("LoadClientTLS = %v, want a config", err)
		}
		writeFile(t, keyFile, []byte("garbage"))
		time.Sleep(time.Hour)
		logger.Info("a line of the program")
		time.Sleep(time.Hour)
		cert, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
		synctest.Wait()
		if err != nil || commonName(t, cert) != certA || handshakes != 3 {
			t.Fatalf("last handshake served %v, %v after %d of the log, want %s after 3: the line and two failures",
				cert, err, handshakes, certA)
		}
	})
}

// TestNewCertReloader logs nothing without an ErrorLog, not even to the default logger.
func TestNewCertReloader(t *testing.T) {
	if r := newCertReloader(&ClientTLSConfig{}, nil); r.log.Enabled(t.Context(), slog.LevelError) {
		t.Fatal("the reloader of a config without an ErrorLog logs, want every record discarded")
	}
}

// TestCertReloaderReloadInterleaved pauses a due handshake after its load while another
// reloads, well or not, and the files change again: the paused one serves the pair that
// the other published, still due when it was, and reads nothing.
func TestCertReloaderReloadInterleaved(t *testing.T) {
	renew := func(t *testing.T, dir, _ string) {
		t.Helper()
		writeKeyPair(t, dir, certB)
	}
	spoil := func(t *testing.T, _, keyFile string) {
		t.Helper()
		writeFile(t, keyFile, []byte("garbage"))
	}
	for want, change := range map[string][2]func(t *testing.T, dir, keyFile string){
		certB: {renew, spoil}, certA: {spoil, renew},
	} {
		synctest.Test(t, func(t *testing.T) {
			r, dir := dueReloader(t)
			resume := pauseAfter(r.pair.Load, func(cur *loadedCert) *tls.Certificate {
				return r.reload(t.Context(), cur)
			})
			change[0](t, dir, r.keyFile)
			other, err := r.clientCertificate(&tls.CertificateRequestInfo{})
			published := r.pair.Load()
			time.Sleep(time.Second)
			change[1](t, dir, r.keyFile)
			paused := resume()
			if err != nil || commonName(t, other) != want || paused != other {
				t.Fatalf("other reload served %v, %v and the paused one %v; want %s for both", other, err, paused, want)
			}
			if cur := r.pair.Load(); cur != published || !cur.due.Equal(time.Now().Add(time.Hour-time.Second)) {
				t.Fatalf("published %+v, want the pair of the other reload, due an hour after it", cur)
			}
		})
	}
}

// dueReloader returns the reloader of a pair of certA that is due, and the folder of
// its files.
func dueReloader(t *testing.T) (r *certReloader, dir string) {
	t.Helper()
	dir = t.TempDir()
	certFile, keyFile := writeKeyPair(t, dir, certA)
	cert, err := loadKeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("loadKeyPair = %v, want the pair", err)
	}
	r = newCertReloader(&ClientTLSConfig{CertFile: certFile, KeyFile: keyFile, Interval: time.Hour}, &cert)
	r.pair.Store(&loadedCert{cert: &cert, due: time.Now()})
	return r, dir
}

// TestCertReloaderReloadWaits holds a due handshake while another reads the files, and
// finds the instant of the next reload with the pair that it then publishes.
func TestCertReloaderReloadWaits(t *testing.T) {
	r, _ := dueReloader(t)
	due := r.pair.Load()
	r.reloading.Lock()
	served := make(chan *tls.Certificate, 1)
	go func() { served <- r.reload(t.Context(), due) }()
	select {
	case cert := <-served:
		t.Fatalf("a second reload served %v beside the first, want it to wait", cert)
	case <-time.After(50 * time.Millisecond):
	}
	r.reloading.Unlock()
	for r.pair.Load() == due {
		runtime.Gosched()
	}
	if left := time.Until(r.pair.Load().due); left <= 0 {
		t.Fatalf("the pair is due %v after it is published, want an hour", left)
	}
	if cert := <-served; commonName(t, cert) != certA {
		t.Fatalf("the reload that waited served %v, want %s", cert, certA)
	}
}

// TestCertReloaderReloadOver fails the reload of a handshake that is over: the failure
// is logged under the values of its context.
func TestCertReloaderReloadOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logged atomic.Int32
		r := newCertReloader(&ClientTLSConfig{ErrorLog: slog.New(markHandler{records: &logged})}, nil)
		ctx, cancel := context.WithCancel(markedContext(t))
		cancel()
		r.reload(ctx, r.pair.Load())
		synctest.Wait()
		if logged.Load() != 1 {
			t.Fatalf("records in a marked context that has not ended = %d, want 1", logged.Load())
		}
	})
}

// TestCertReloaderReloadLogsUnderTheContext warns of a failed reload under the values
// of the context that the handshake of a connection gets.
func TestCertReloaderReloadLogsUnderTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certFile, keyFile := writeKeyPair(t, t.TempDir(), certA)
		pair, err := loadKeyPair(certFile, keyFile)
		if err != nil {
			t.Fatalf("loadKeyPair = %v, want the pair", err)
		}
		var logged atomic.Int32
		cfg, err := LoadClientTLS(&ClientTLSConfig{ErrorLog: slog.New(markHandler{records: &logged}),
			CertFile: certFile, KeyFile: keyFile, CAFile: certFile, Interval: time.Minute})
		if err != nil {
			t.Fatalf("LoadClientTLS = %v, want a config", err)
		}
		cfg.ServerName = certA
		writeFile(t, keyFile, []byte("garbage"))
		time.Sleep(time.Minute)
		clientEnd, serverEnd := net.Pipe()
		server := tls.Server(serverEnd, &tls.Config{Certificates: []tls.Certificate{pair},
			MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true})
		served := make(chan error, 1)
		go func() { served <- server.HandshakeContext(t.Context()) }()
		err = errors.Join(tls.Client(clientEnd, cfg).HandshakeContext(markedContext(t)), <-served)
		synctest.Wait()
		if err != nil || logged.Load() != 1 {
			t.Fatalf("handshake = %v with %d records in its context, want nil with 1", err, logged.Load())
		}
	})
}

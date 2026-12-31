package cred

import (
	"net/http"
	"testing"
	"time"
)

// TestDefaultTimeout bounds every source by its Timeout, 10s when that is zero, in a
// copy of its HTTPClient that refuses redirects.
func TestDefaultTimeout(t *testing.T) {
	for timeout, want := range map[time.Duration]time.Duration{0: wantTimeout, customTimeout: customTimeout} {
		base := &http.Client{Timeout: time.Minute}
		for _, src := range timedSources(t, base, timeout) {
			if c := sourceClient(t, src); c.Timeout != want || !guarded(c) || base.Timeout != time.Minute {
				t.Errorf("%T with Timeout %v: timeout %v, refusing redirects %t, HTTPClient left with %v; want %v, "+
					"true and 1m", src, timeout, c.Timeout, guarded(c), base.Timeout, want)
			}
		}
	}
}

// timedSources builds every token source that takes a Timeout with base and timeout.
func timedSources(t *testing.T, base *http.Client, timeout time.Duration) []TokenSource {
	t.Helper()
	builds := []func() (TokenSource, error){
		func() (TokenSource, error) {
			return NewClientCredentials(&ClientCredentialsConfig{ClientConfig: ClientConfig{
				HTTPClient: base, TokenURL: idpEndpoint, ClientID: "c", Timeout: timeout,
			}})
		},
		func() (TokenSource, error) {
			return NewAzureMSI(&AzureMSIConfig{HTTPClient: base, Resource: "r", Timeout: timeout})
		},
		func() (TokenSource, error) {
			return NewGCPMetadata(&GCPMetadataConfig{HTTPClient: base, Timeout: timeout})
		},
	}
	sources := make([]TokenSource, 0, len(builds))
	for _, build := range builds {
		src, err := build()
		if err != nil {
			t.Fatalf("build = %v, want a source", err)
		}
		sources = append(sources, src)
	}
	return sources
}

func sourceClient(t *testing.T, src TokenSource) *http.Client {
	t.Helper()
	switch s := src.(type) {
	case *clientCredentials:
		return s.endpoint.client
	case *metadataSource:
		return s.client
	}
	t.Fatalf("sourceClient(%T) = no client, want a source of this package", src)
	return nil
}

func TestDefaultAzureMSIEndpoint(t *testing.T) {
	src, err := NewAzureMSI(&AzureMSIConfig{Resource: "r"})
	if err != nil {
		t.Fatalf("NewAzureMSI = %v, want a source", err)
	}
	want := "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=r"
	if m, ok := src.(*metadataSource); !ok || m.target.String() != want {
		t.Fatalf("source = %+v, want target %s", src, want)
	}
}

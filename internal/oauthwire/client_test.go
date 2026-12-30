package oauthwire

import (
	"net/url"
	"testing"
)

// The client of the parameter tests, and its credential.
const (
	testClient    = oddText + "/"
	testClientKey = oddText + "="
)

func TestSetClientParams(t *testing.T) {
	t.Parallel()
	for secret, want := range map[string]url.Values{
		testClientKey: {"client_id": {testClient}, "client_secret": {testClientKey}, ParamScope: {"a"}},
		"":            {"client_id": {testClient}, ParamScope: {"a"}},
	} {
		form := url.Values{ParamScope: {"a"}, ParamClientID: {"stale"}}
		SetClientParams(form, testClient, secret)
		if form.Encode() != want.Encode() {
			t.Errorf("SetClientParams(secret %q) = %v, want %v", secret, form, want)
		}
	}
}

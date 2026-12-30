package authware

import (
	"errors"
	"testing"
)

func TestCheckOutboundURL(t *testing.T) {
	const loopback, want = "http://LocalHost:8080/V2.0?x=Y", "http://localhost:8080/V2.0?x=Y"
	if u, err := CheckOutboundURL(loopback); err != nil || u.String() != want {
		t.Errorf("CheckOutboundURL(%s) = %v, %v; want %s", loopback, u, err, want)
	}
	const refusal = "authware: insecure URL: userinfo not allowed"
	if u, err := CheckOutboundURL("https://user:s3cret@idp.example"); u != nil || !errors.Is(err, ErrInsecureURL) ||
		err.Error() != refusal {
		t.Errorf("CheckOutboundURL(userinfo) = %v, %v; want nil, %s", u, err, refusal)
	}
}

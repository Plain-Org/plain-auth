package jwt_test

import (
	"context"
	"testing"
	"time"

	plainauth "github.com/Plain-Org/plain-auth"
	"github.com/Plain-Org/plain-auth/plugins/jwt"
)

// New refuses an RSA modulus below 2048 bits or of odd length and accepts
// even lengths above it.
func TestNewChecksRSAModulusLength(t *testing.T) {
	for _, bits := range []int{1024, 2040, 2049, 3071} {
		if _, err := jwt.New(jwt.Options{Algorithm: "RS256", RSAModulusBits: bits}); err == nil {
			t.Fatalf("accepted a %d-bit RSA modulus", bits)
		}
	}
	for _, bits := range []int{2050, 3072, 4096} {
		if _, err := jwt.New(jwt.Options{Algorithm: "PS256", RSAModulusBits: bits}); err != nil {
			t.Fatalf("refused a %d-bit RSA modulus: %v", bits, err)
		}
	}
}

// New refuses a key path without a leading slash or with "..", as another
// runtime does, and a negative rotation interval or grace period or a
// lifetime under a second.
func TestNewChecksKeyPath(t *testing.T) {
	negative, zero := -time.Hour, time.Duration(0)
	for _, bad := range []jwt.Options{
		{JWKSPath: "jwks"},
		{JWKSPath: "/keys/../jwks"},
		{RotationInterval: -time.Minute},
		{GracePeriod: &negative},
		{Expiration: 500 * time.Millisecond},
	} {
		if _, err := jwt.New(bad); err == nil {
			t.Fatalf("New accepted %+v", bad)
		}
	}
	for _, good := range []jwt.Options{
		{JWKSPath: "/.well-known/jwks.json"},
		{GracePeriod: &zero},
		{Expiration: time.Second, RotationInterval: time.Hour},
	} {
		if _, err := jwt.New(good); err != nil {
			t.Fatalf("New refused %+v: %v", good, err)
		}
	}
}

// New refuses key-agreement and HMAC algorithms, which cannot publish a
// public signing key, as the signing algorithm or an additional one.
func TestNewRefusesUnsupportedAlgorithms(t *testing.T) {
	for _, alg := range []string{"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW", "HS256", "none"} {
		if _, err := jwt.New(jwt.Options{Algorithm: alg}); err == nil {
			t.Fatalf("accepted %s as the signing algorithm", alg)
		}
		if _, err := jwt.New(jwt.Options{AdditionalAlgorithms: []string{alg}}); err == nil {
			t.Fatalf("accepted %s as an additional algorithm", alg)
		}
	}
}

// A remote key set needs an explicit algorithm and a usable absolute
// address.
func TestNewChecksRemoteKeySet(t *testing.T) {
	if _, err := jwt.New(jwt.Options{RemoteJWKSURL: "https://keys.example.test/jwks.json"}); err == nil {
		t.Fatal("accepted a remote key set without an explicit algorithm")
	}
	for _, raw := range []string{"not-a-url", "http://", "//example.com", "example.com/jwks", "http://keys.example.test/jwks", "https://user@keys.example.test/jwks", "https://keys.example.test/jwks#v1", "https://:443/jwks", "https://keys.example.test/jwks#"} {
		if _, err := jwt.New(jwt.Options{Algorithm: "ES256", RemoteJWKSURL: raw}); err == nil {
			t.Fatalf("accepted remote key-set URL %q", raw)
		}
	}
	for _, raw := range []string{"https://example.com/.well-known/jwks.json", "https://example.com:8080/jwks.json", "https://example.com/jwks?version=1&format=json", "http://localhost:8080/jwks"} {
		if _, err := jwt.New(jwt.Options{Algorithm: "ES256", RemoteJWKSURL: raw}); err != nil {
			t.Fatalf("refused remote key-set URL %q: %v", raw, err)
		}
	}
}

// A custom signer needs a remote key set, since this server publishes no
// keys of its own for it.
func TestNewRequiresRemoteKeySetForSigner(t *testing.T) {
	sign := func(context.Context, plainauth.JWTSigningRequest) (string, error) { return "", nil }
	if _, err := jwt.New(jwt.Options{Algorithm: "EdDSA", Sign: sign}); err == nil {
		t.Fatal("accepted a custom signer without a remote key set")
	}
	if _, err := jwt.New(jwt.Options{Algorithm: "EdDSA", RemoteJWKSURL: "https://keys.example.test/jwks.json", Sign: sign}); err != nil {
		t.Fatal("refused a custom signer with a remote key set", err)
	}
}

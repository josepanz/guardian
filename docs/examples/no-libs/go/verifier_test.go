package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func testVerifier(t *testing.T) (*Verifier, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewVerifierWithKeyfunc(func(*jwt.Token) (any, error) { return &key.PublicKey, nil }), key
}

func sign(t *testing.T, key any, method jwt.SigningMethod, typ, aud string, exp time.Duration, extra map[string]any) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": issuer, "aud": aud, "sub": "user-1", "iat": now.Unix(), "exp": now.Add(exp).Unix(),
		"permissions": []string{"orders:*"},
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = typ
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAccepts(t *testing.T) {
	v, key := testVerifier(t)
	c, err := v.Verify(sign(t, key, jwt.SigningMethodES256, "at+jwt", audience, 5*time.Minute, nil))
	if err != nil || c.Subject != "user-1" {
		t.Fatalf("debía aceptar: %v", err)
	}
}

func TestRejects(t *testing.T) {
	v, key := testVerifier(t)
	cases := map[string]string{
		"aud ajena":      sign(t, key, jwt.SigningMethodES256, "at+jwt", "https://otra-api.example.com", 5*time.Minute, nil),
		"vencido":        sign(t, key, jwt.SigningMethodES256, "at+jwt", audience, -10*time.Minute, nil),
		"typ distinto":   sign(t, key, jwt.SigningMethodES256, "JWT", audience, 5*time.Minute, nil),
		"token atado":    sign(t, key, jwt.SigningMethodES256, "at+jwt", audience, 5*time.Minute, map[string]any{"cnf": map[string]any{"jkt": "x"}}),
		"alg HS256":      sign(t, []byte("0123456789abcdef0123456789abcdef"), jwt.SigningMethodHS256, "at+jwt", audience, 5*time.Minute, nil),
		"alg none":       sign(t, jwt.UnsafeAllowNoneSignatureType, jwt.SigningMethodNone, "at+jwt", audience, 5*time.Minute, nil),
	}
	for name, token := range cases {
		if _, err := v.Verify(token); err == nil {
			t.Errorf("%s: debía rechazar", name)
		}
	}
}

func TestPermissionAndACR(t *testing.T) {
	c := &Claims{Permissions: []string{"orders:*"}, ACR: "urn:guardian:acr:1"}
	if err := c.RequirePermission("orders:read"); err != nil {
		t.Fatal(err)
	}
	if ae, ok := c.RequirePermission("invoices:read").(*AuthError); !ok || ae.Status != 403 {
		t.Fatal("debía ser 403")
	}
	if ae, ok := c.RequireACR("urn:guardian:acr:2", 0).(*AuthError); !ok || ae.Status != 401 || ae.WWWAuthenticate == "" {
		t.Fatal("debía ser 401 con desafío")
	}
	c.ACR, c.AuthTime = "urn:guardian:acr:2", time.Now().Unix()
	if err := c.RequireACR("urn:guardian:acr:2", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
}

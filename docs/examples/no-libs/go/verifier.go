// Package main verifica access tokens de guardian con golang-jwt y keyfunc (sin librerías de guardian).
// alg en lista cerrada, typ at+jwt, iss exacto, aud = recurso, exp/nbf con tolerancia de 30 s,
// JWKS en caché con refresco limitado ante un kid desconocido (keyfunc), y se rechaza `cnf`.
package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

const (
	issuer   = "https://auth.example.com"
	audience = "https://api.example.com"
)

var acrLevels = []string{"urn:guardian:acr:1", "urn:guardian:acr:2", "urn:guardian:acr:3"}

// Claims son los claims de guardian que usa la API.
type Claims struct {
	Permissions []string `json:"permissions"`
	ACR         string   `json:"acr"`
	AuthTime    int64    `json:"auth_time"`
	Cnf         any      `json:"cnf"`
	jwt.RegisteredClaims
}

// AuthError es un 401 (con desafío opcional) o un 403.
type AuthError struct {
	Status          int
	WWWAuthenticate string
}

func (e *AuthError) Error() string { return http.StatusText(e.Status) }

// Verifier valida tokens contra una fuente de claves.
type Verifier struct {
	keyfunc jwt.Keyfunc
	parser  *jwt.Parser
}

// NewVerifier descarga la JWKS de guardian y la mantiene en caché. keyfunc la refresca en segundo plano
// y, ante un kid desconocido, la vuelve a pedir con un límite de frecuencia por defecto.
func NewVerifier(ctx context.Context) (*Verifier, error) {
	k, err := keyfunc.NewDefaultCtx(ctx, []string{issuer + "/.well-known/jwks.json"})
	if err != nil {
		return nil, err
	}
	return NewVerifierWithKeyfunc(k.Keyfunc), nil
}

// NewVerifierWithKeyfunc permite inyectar otra fuente de claves (las pruebas usan una local).
func NewVerifierWithKeyfunc(kf jwt.Keyfunc) *Verifier {
	return &Verifier{
		keyfunc: kf,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{"ES256", "RS256"}), // lista cerrada: nunca "none" ni HS*
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithLeeway(30*time.Second),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
		),
	}
}

// Verify devuelve los claims o un *AuthError 401.
func (v *Verifier) Verify(token string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := v.parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if typ, _ := t.Header["typ"].(string); typ != "at+jwt" {
			return nil, errors.New("typ inesperado")
		}
		return v.keyfunc(t)
	})
	if err != nil || !parsed.Valid || claims.Subject == "" || claims.Cnf != nil {
		// Un token atado a una clave (cnf: DPoP/mTLS) se rechaza: no validamos la prueba de posesión.
		return nil, &AuthError{Status: http.StatusUnauthorized, WWWAuthenticate: `Bearer realm="api"`}
	}
	return claims, nil
}

func covers(granted, required string) bool {
	return granted == required || (strings.HasSuffix(granted, ":*") && strings.HasPrefix(required, strings.TrimSuffix(granted, "*")))
}

// RequirePermission devuelve 403 si falta el permiso (orders:* cubre orders:read).
func (c *Claims) RequirePermission(required string) error {
	for _, g := range c.Permissions {
		if covers(g, required) {
			return nil
		}
	}
	return &AuthError{Status: http.StatusForbidden}
}

// RequireACR devuelve 401 insufficient_user_authentication (RFC 9470) si el acr no alcanza o es viejo.
func (c *Claims) RequireACR(acr string, maxAge time.Duration) error {
	need, have := slices.Index(acrLevels, acr), slices.Index(acrLevels, c.ACR)
	stale := maxAge > 0 && time.Since(time.Unix(c.AuthTime, 0)) > maxAge
	if need < 0 || have < need || stale {
		challenge := `Bearer error="insufficient_user_authentication", acr_values="` + acr + `"`
		if maxAge > 0 {
			challenge += `, max_age="` + strconv.FormatInt(int64(maxAge.Seconds()), 10) + `"`
		}
		return &AuthError{Status: http.StatusUnauthorized, WWWAuthenticate: challenge}
	}
	return nil
}

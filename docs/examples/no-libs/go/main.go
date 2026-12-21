package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
)

type handlerFunc func(w http.ResponseWriter, r *http.Request, c *Claims) error

// authenticated envuelve un handler: valida el Bearer y traduce AuthError a 401/403.
func authenticated(v *Verifier, h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var err error
		var claims *Claims
		if !ok {
			err = &AuthError{Status: http.StatusUnauthorized, WWWAuthenticate: `Bearer realm="api"`}
		} else if claims, err = v.Verify(token); err == nil {
			err = h(w, r, claims)
		}
		var ae *AuthError
		if errors.As(err, &ae) {
			if ae.WWWAuthenticate != "" {
				w.Header().Set("WWW-Authenticate", ae.WWWAuthenticate)
			}
			w.WriteHeader(ae.Status)
		} else if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := NewVerifier(ctx) // falla cerrado si la JWKS no se puede descargar al arrancar
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders", authenticated(v, func(w http.ResponseWriter, _ *http.Request, c *Claims) error {
		if err := c.RequirePermission("orders:read"); err != nil {
			return err
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
		return nil
	}))
	mux.HandleFunc("POST /orders/refund", authenticated(v, func(w http.ResponseWriter, _ *http.Request, c *Claims) error {
		if err := c.RequirePermission("orders:refund"); err != nil {
			return err
		}
		if err := c.RequireACR("urn:guardian:acr:2", 5*time.Minute); err != nil { // acción crítica
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}))
	srv := &http.Server{Addr: "127.0.0.1:4200", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

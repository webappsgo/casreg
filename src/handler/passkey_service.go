package handler

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func passkeyIDFromRequest(r *http.Request) string {
	id := chi.URLParam(r, "id")
	if id == "" {
		id = chi.URLParam(r, "passkey_id")
	}
	return id
}

func passkeySessionBinding(r *http.Request, userType string) string {
	cookieName := middleware.UserSessionCookie
	if userType == "server_admin" {
		cookieName = middleware.AdminSessionCookie
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func webAuthnInstance(r *http.Request, cfg *config.Config) (string, string, *webauthn.WebAuthn, error) {
	if cfg == nil || !cfg.Security.PasskeysEnabled {
		return "", "", nil, errors.New("passkey support is disabled")
	}
	origin, ok := (&PublicPages{cfg: cfg}).BuildOrigin(r)
	if !ok {
		return "", "", nil, errors.New("trusted WebAuthn origin is unavailable")
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", nil, errors.New("trusted WebAuthn origin is unavailable")
	}
	rpID := parsed.Hostname()
	instance, err := webAuthnForStoredOrigin(cfg, origin, rpID)
	return origin, rpID, instance, err
}

func webAuthnForStoredOrigin(cfg *config.Config, origin, rpID string) (*webauthn.WebAuthn, error) {
	rpName := "casreg"
	if cfg != nil && strings.TrimSpace(cfg.Application.Name) != "" {
		rpName = cfg.Application.Name
	}
	return webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: rpName, RPOrigins: []string{origin}})
}

func storedPasskeyCredential(row model.Passkey) (webauthn.Credential, error) {
	id, idErr := base64.RawURLEncoding.DecodeString(row.CredentialID)
	publicKey, keyErr := base64.StdEncoding.DecodeString(row.PublicKey)
	var transports []protocol.AuthenticatorTransport
	var transportErr error
	if row.Transports != "" {
		transportErr = json.Unmarshal([]byte(row.Transports), &transports)
	}
	aaguid, aaguidErr := hex.DecodeString(row.AAGUID)
	if idErr != nil || keyErr != nil || transportErr != nil || aaguidErr != nil || len(id) == 0 || len(publicKey) == 0 {
		return webauthn.Credential{}, errors.New("stored passkey is invalid")
	}
	return webauthn.Credential{ID: id, PublicKey: publicKey, Transport: transports, Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true}, Authenticator: webauthn.Authenticator{AAGUID: aaguid, SignCount: row.SignCount}}, nil
}

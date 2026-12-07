package handler

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
)

type cachedOIDCProvider struct {
	provider  *oidc.Provider
	expiresAt time.Time
}

var oidcProviderCache = struct {
	sync.Mutex
	items map[string]cachedOIDCProvider
}{items: make(map[string]cachedOIDCProvider)}

// OIDCAPIStart creates a PKCE-bound browser transaction for a native client.
func OIDCAPIStart(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		name := chi.URLParam(r, "provider")
		provider, ok := enabledOIDCProvider(cfg, name)
		if !ok {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Provider is unavailable", nil)
			return
		}
		key, err := externalAuthKey(cfg)
		callback, callbackErr := externalAuthAbsoluteURL(r, cfg, "/server/auth/oidc/"+url.PathEscape(name)+"/callback")
		if err != nil || callbackErr != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		transaction, requestID, state, nonce, verifier, err := model.CreateExternalAuthTransaction(db, "oidc", name, key)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to start external authentication", nil)
			return
		}
		if err := model.SetExternalAuthClientMode(db, transaction.ID, "native"); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to start external authentication", nil)
			return
		}
		oidcProvider, err := discoverOIDCProvider(r.Context(), provider)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		oauthConfig := oidcOAuthConfig(provider, oidcProvider, callback)
		redirect := oauthConfig.AuthCodeURL(state,
			oauth2.SetAuthURLParam("nonce", nonce),
			oauth2.SetAuthURLParam("code_challenge", model.ExternalAuthPKCEChallenge(verifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		)
		writeSuccess(w, r, http.StatusOK, map[string]string{"redirect_url": redirect, "request_id": requestID})
	}
}

// OIDCBrowserStart begins a server-rendered browser login.
func OIDCBrowserStart(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		name := chi.URLParam(r, "provider")
		provider, ok := enabledOIDCProvider(cfg, name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		key, err := externalAuthKey(cfg)
		callback, callbackErr := externalAuthAbsoluteURL(r, cfg, "/server/auth/oidc/"+url.PathEscape(name)+"/callback")
		if err != nil || callbackErr != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		transaction, _, state, nonce, verifier, err := model.CreateExternalAuthTransaction(db, "oidc", name, key)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusInternalServerError)
			return
		}
		if err := model.SetExternalAuthClientMode(db, transaction.ID, "browser"); err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusInternalServerError)
			return
		}
		discovery, err := discoverOIDCProvider(r.Context(), provider)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		oauthConfig := oidcOAuthConfig(provider, discovery, callback)
		location := oauthConfig.AuthCodeURL(state,
			oauth2.SetAuthURLParam("nonce", nonce),
			oauth2.SetAuthURLParam("code_challenge", model.ExternalAuthPKCEChallenge(verifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		)
		http.Redirect(w, r, location, http.StatusFound)
	}
}

// OIDCBrowserCallback validates the provider response and either issues a local
// session or stages a first-login identity for username confirmation.
func OIDCBrowserCallback(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "provider")
		provider, ok := enabledOIDCProvider(cfg, name)
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		authenticated := false
		defer func() { recordExternalAuthAudit(db, r, "oidc", name, authenticated) }()
		key, err := externalAuthKey(cfg)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		transaction, err := model.FindExternalAuthTransactionByState(db, "oidc", name, r.URL.Query().Get("state"))
		if err != nil {
			http.Error(w, "The sign-in request is invalid or expired", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
			_ = db.Model(&transaction).Update("status", "failed").Error
			http.Error(w, "External sign-in was not completed", http.StatusUnauthorized)
			return
		}
		verifier, err := transaction.ExternalAuthPKCEVerifier(key)
		if err != nil {
			http.Error(w, "The sign-in request is invalid or expired", http.StatusBadRequest)
			return
		}
		callback, err := externalAuthAbsoluteURL(r, cfg, "/server/auth/oidc/"+url.PathEscape(name)+"/callback")
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		discovery, err := discoverOIDCProvider(r.Context(), provider)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		oauthConfig := oidcOAuthConfig(provider, discovery, callback)
		token, err := oauthConfig.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.SetAuthURLParam("code_verifier", verifier))
		if err != nil {
			http.Error(w, "External sign-in could not be verified", http.StatusUnauthorized)
			return
		}
		rawIDToken, _ := token.Extra("id_token").(string)
		if rawIDToken == "" {
			http.Error(w, "External sign-in could not be verified", http.StatusUnauthorized)
			return
		}
		idToken, err := discovery.Verifier(&oidc.Config{ClientID: provider.ClientID}).Verify(r.Context(), rawIDToken)
		if err != nil || idToken.Nonce == "" || subtle.ConstantTimeCompare([]byte(model.HashToken(idToken.Nonce)), []byte(transaction.NonceHash)) != 1 {
			http.Error(w, "External sign-in could not be verified", http.StatusUnauthorized)
			return
		}
		claims := map[string]any{}
		if err := idToken.Claims(&claims); err != nil {
			http.Error(w, "External sign-in could not be verified", http.StatusUnauthorized)
			return
		}
		if !externalAdminGroupMatch(oidcGroups(provider, claims), provider.AdminGroups) {
			if err := revokeExternalAdminWhenUnmapped(db, "oidc", name, stringClaim(claims, "sub")); err != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
		}
		identity, err := oidcIdentity(provider, name, claims, cfg.Users.Enabled, externalAdminGroupMatch(oidcGroups(provider, claims), provider.AdminGroups))
		if err != nil {
			http.Error(w, "External account cannot sign in", http.StatusForbidden)
			return
		}
		groupsJSON, _ := json.Marshal(identity.Groups)
		accountType, accountID, found, err := syncOIDCIdentity(db, provider, identity, string(groupsJSON))
		if err != nil {
			http.Error(w, "External account cannot sign in", http.StatusForbidden)
			return
		}
		if !found {
			binding, randomErr := model.GenerateUserToken()
			if randomErr != nil || model.StageExternalAuthIdentityByState(db, "oidc", name, r.URL.Query().Get("state"), binding, key, identity) != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: externalPreAuthCookie, Value: binding, Path: pagePath(r, cfg, "/server/auth/external"), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(model.ExternalAuthTransactionTTL), MaxAge: int(model.ExternalAuthTransactionTTL.Seconds())})
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/external/username"), http.StatusSeeOther)
			return
		}
		if _, err := model.CompleteExternalAuthTransactionByID(db, transaction.ID, accountType, accountID); err != nil {
			http.Error(w, "External sign-in could not continue", http.StatusBadRequest)
			return
		}
		source := "oidc:" + name
		hasTOTP, err := model.HasEnabledTOTP(db, accountType, accountID)
		if err != nil {
			http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
			return
		}
		hasPasskey, err := model.HasPasskeys(db, accountType, accountID)
		if err != nil {
			http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
			return
		}
		if hasTOTP || hasPasskey {
			if err := issuePartialLogin(w, r, cfg, db, accountType, accountID, source); err != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
			return
		}
		if err := issueBrowserSessionFromSource(w, r, cfg, db, accountType, accountID, "oidc", source); err != nil {
			http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
			return
		}
		authenticated = true
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login?external=complete"), http.StatusSeeOther)
	}
}

// OIDCAPIExchange consumes the native client's one-time exchange transaction.
func OIDCAPIExchange(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		name := chi.URLParam(r, "provider")
		if _, ok := enabledOIDCProvider(cfg, name); !ok {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Provider is unavailable", nil)
			return
		}
		var request struct {
			RequestID string `json:"request_id"`
			Code      string `json:"code"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.RequestID == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Authentication request is invalid", nil)
			return
		}
		accountType, accountID, err := model.ConsumeExternalAuthTransaction(db, request.RequestID, request.Code)
		if errors.Is(err, model.ErrExternalAuthTransactionExpired) {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Authentication request is invalid", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Authentication request is invalid", nil)
			return
		}
		if accountType == "pending" {
			writeSuccess(w, r, http.StatusAccepted, map[string]any{"status": "pending"})
			return
		}
		writeExternalAPIAuthentication(w, r, cfg, db, accountType, accountID, "oidc:"+name)
	}
}

func writeExternalAPIAuthentication(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, accountType string, accountID uint, source string) {
	hasTOTP, err := model.HasEnabledTOTP(db, accountType, accountID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
		return
	}
	hasPasskey, err := model.HasPasskeys(db, accountType, accountID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
		return
	}
	if hasTOTP || hasPasskey {
		partial, err := model.CreatePartialSessionWithMethod(db, accountType, accountID, source)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to continue authentication", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partial, "expires_in": int(model.PartialSessionTTL.Seconds())})
		return
	}
	writeAPIAuthenticationFromSource(w, r, cfg, db, accountType, accountID, false, source)
}

func discoverOIDCProvider(ctx context.Context, provider config.OIDCProviderConfig) (*oidc.Provider, error) {
	cacheTTL := time.Hour
	if duration, err := time.ParseDuration(provider.DiscoveryCacheTTL); err == nil && duration > 0 {
		cacheTTL = duration
	}
	issuer := strings.TrimRight(provider.Issuer, "/")
	oidcProviderCache.Lock()
	if cached, ok := oidcProviderCache.items[issuer]; ok && time.Now().Before(cached.expiresAt) {
		oidcProviderCache.Unlock()
		return cached.provider, nil
	}
	oidcProviderCache.Unlock()
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 10 * time.Second}
	requestCtx = context.WithValue(requestCtx, oauth2.HTTPClient, client)
	found, err := oidc.NewProvider(requestCtx, issuer)
	if err != nil {
		return nil, err
	}
	oidcProviderCache.Lock()
	oidcProviderCache.items[issuer] = cachedOIDCProvider{provider: found, expiresAt: time.Now().Add(cacheTTL)}
	oidcProviderCache.Unlock()
	return found, nil
}

func oidcOAuthConfig(configured config.OIDCProviderConfig, provider *oidc.Provider, callback string) oauth2.Config {
	scopes := append([]string(nil), configured.Scopes...)
	hasOpenID := false
	for _, scope := range scopes {
		if scope == oidc.ScopeOpenID {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	if len(scopes) == 1 {
		scopes = append(scopes, "profile", "email")
	}
	return oauth2.Config{ClientID: configured.ClientID, ClientSecret: configured.ClientSecret, Endpoint: provider.Endpoint(), Scopes: scopes, RedirectURL: callback}
}

func externalAuthKey(cfg *config.Config) ([]byte, error) {
	if cfg == nil || cfg.Security.EncryptionKey == "" {
		return nil, errors.New("encryption key is unavailable")
	}
	key, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("encryption key is invalid")
	}
	return key, nil
}

func externalAuthAbsoluteURL(r *http.Request, cfg *config.Config, path string) (string, error) {
	if cfg == nil || !strings.HasPrefix(path, "/") {
		return "", errors.New("public URL cannot be resolved")
	}
	value := (&PublicPages{cfg: cfg}).BuildURL(r, path)
	if value == "" {
		return "", errors.New("public URL cannot be resolved")
	}
	return value, nil
}

func oidcIdentity(provider config.OIDCProviderConfig, name string, claims map[string]any, usersEnabled, admin bool) (model.ExternalAuthIdentity, error) {
	value := func(key, fallback string) string {
		claimName := provider.ClaimsMapping[key]
		if claimName == "" {
			claimName = fallback
		}
		result, _ := claims[claimName].(string)
		return strings.TrimSpace(result)
	}
	sub, _ := claims["sub"].(string)
	username := value("username", "preferred_username")
	if username == "" {
		username = value("email", "email")
	}
	email := value("email", "email")
	if sub == "" || username == "" || !admin && !usersEnabled {
		return model.ExternalAuthIdentity{}, errors.New("required OIDC identity claims are missing")
	}
	accountType := "user"
	if admin {
		accountType = "server_admin"
	}
	return model.ExternalAuthIdentity{ProviderType: "oidc", ProviderName: name, ExternalID: sub, Username: username, Email: email, DisplayName: value("name", "name"), Groups: oidcGroups(provider, claims), AccountType: accountType}, nil
}

func oidcGroups(provider config.OIDCProviderConfig, claims map[string]any) []string {
	claim := provider.ClaimsMapping["groups"]
	if claim == "" {
		claim = "groups"
	}
	switch value := claims[claim].(type) {
	case []any:
		groups := make([]string, 0, len(value))
		for _, item := range value {
			if group, ok := item.(string); ok && group != "" {
				groups = append(groups, group)
			}
		}
		return groups
	case []string:
		return value
	case string:
		if value != "" {
			return []string{value}
		}
	}
	return []string{}
}

func stringClaim(claims map[string]any, name string) string {
	value, _ := claims[name].(string)
	return value
}

func syncOIDCIdentity(db *gorm.DB, provider config.OIDCProviderConfig, identity model.ExternalAuthIdentity, groupsJSON string) (string, uint, bool, error) {
	existing, err := model.FindExternalIdentityForAccount(db, "oidc", identity.ProviderName, identity.ExternalID, identity.AccountType)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if !provider.AutoRegister {
			return "", 0, false, errors.New("external account is not provisioned")
		}
		return identity.AccountType, 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	if identity.AccountType == "server_admin" {
		var admin model.ServerAdmin
		if err := db.First(&admin, existing.AccountID).Error; err != nil || !admin.IsActive && admin.IdentitySource != "oidc:"+provider.Name {
			return "", 0, false, errors.New("external administrator is unavailable")
		}
		if !admin.IsActive {
			admin.IsActive = true
		}
		admin.ExternalGroups, admin.ExternalLastSync = groupsJSON, timePointer(time.Now().UTC())
		if err := db.Model(&admin).Updates(map[string]any{"identity_source": "oidc:" + provider.Name, "external_id": identity.ExternalID, "external_groups": groupsJSON, "external_last_sync": admin.ExternalLastSync, "is_active": true}).Error; err != nil {
			return "", 0, false, err
		}
		existing.GroupsJSON = groupsJSON
		if err := model.LinkExternalIdentity(db, existing); err != nil {
			return "", 0, false, err
		}
		return "server_admin", admin.ID, true, nil
	}
	var user model.User
	if err := db.First(&user, existing.AccountID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" {
		return "", 0, false, errors.New("external user is unavailable")
	}
	roleName := externalRole(identity.Groups, provider.RoleMapping)
	var role model.ServerRole
	if err := db.Where("name = ?", roleName).First(&role).Error; err != nil {
		return "", 0, false, err
	}
	user.Role, user.RoleID = roleName, role.ID
	if err := db.Model(&user).Updates(map[string]any{"identity_source": "oidc:" + provider.Name, "external_id": identity.ExternalID, "role": roleName, "role_id": role.ID, "external_groups": groupsJSON, "external_last_sync": time.Now().UTC()}).Error; err != nil {
		return "", 0, false, err
	}
	existing.GroupsJSON = groupsJSON
	if err := model.LinkExternalIdentity(db, existing); err != nil {
		return "", 0, false, err
	}
	return "user", user.ID, true, nil
}

func timePointer(value time.Time) *time.Time { return &value }

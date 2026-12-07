package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

var ldapServiceBackoff = struct {
	sync.Mutex
	until map[string]time.Time
}{until: make(map[string]time.Time)}

type ldapIdentityFailure struct {
	failures   []time.Time
	blockedTil time.Time
}

var ldapIdentityFailures = struct {
	sync.Mutex
	items map[string]ldapIdentityFailure
}{items: make(map[string]ldapIdentityFailure)}

// LDAPAPIAuthenticate checks directory credentials and returns a token or onboarding handoff.
func LDAPAPIAuthenticate(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		name := chi.URLParam(r, "provider")
		provider, ok := enabledLDAPProvider(cfg, name)
		var input struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !ok || decodeIdentityRequest(w, r, &input) != nil || strings.TrimSpace(input.Username) == "" || input.Password == "" {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		if !allowLDAPIdentityAttempt(name, input.Username) {
			writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many sign-in attempts", nil)
			return
		}
		identity, err := authenticateLDAP(r.Context(), provider, input.Username, input.Password)
		if err != nil {
			recordLDAPIdentityFailure(name, input.Username)
			recordExternalAuthAudit(db, r, "ldap", name, false)
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		clearLDAPIdentityFailures(name, input.Username)
		if !externalAdminGroupMatch(identity.Groups, provider.AdminGroups) {
			if err := revokeExternalAdminWhenUnmapped(db, "ldap", name, identity.ExternalID); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete authentication", nil)
				return
			}
		}
		accountType := "user"
		if externalAdminGroupMatch(identity.Groups, provider.AdminGroups) {
			accountType = "server_admin"
		}
		identity.AccountType = accountType
		if accountType == "user" && !cfg.Users.Enabled {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		groupsJSON, _ := json.Marshal(identity.Groups)
		accountType, accountID, found, err := syncLDAPIdentity(cfg, db, provider, identity, string(groupsJSON))
		if err != nil {
			recordExternalAuthAudit(db, r, "ldap", name, false)
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
			return
		}
		if !found {
			if !provider.AutoRegister {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed", nil)
				return
			}
			key, err := externalAuthKey(cfg)
			origin, originErr := externalAuthAbsoluteURL(r, cfg, "/server/auth/external/username")
			if err != nil || originErr != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "External sign-in is unavailable", nil)
				return
			}
			_, requestID, _, _, _, err := model.CreateExternalAuthTransaction(db, "ldap", name, key)
			if err != nil || model.StageExternalAuthIdentityForRequest(db, "ldap", name, requestID, key, identity) != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to continue authentication", nil)
				return
			}
			writeSuccess(w, r, http.StatusAccepted, map[string]string{"status": "username_required", "request_id": requestID, "redirect_url": origin + "?request_id=" + url.QueryEscape(requestID)})
			return
		}
		recordExternalAuthAudit(db, r, "ldap", name, true)
		writeExternalAPIAuthentication(w, r, cfg, db, accountType, accountID, "ldap:"+name)
	}
}

// LDAPAPIExchange collects a native LDAP onboarding transaction after browser confirmation.
func LDAPAPIExchange(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		name := chi.URLParam(r, "provider")
		if _, ok := enabledLDAPProvider(cfg, name); !ok {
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
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Authentication request is invalid", nil)
			return
		}
		if accountType == "pending" {
			writeSuccess(w, r, http.StatusAccepted, map[string]string{"status": "pending"})
			return
		}
		writeExternalAPIAuthentication(w, r, cfg, db, accountType, accountID, "ldap:"+name)
	}
}

// LDAPBrowserLogin serves provider login form and authenticates a POSTed user.
func LDAPBrowserLogin(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "provider")
		provider, ok := enabledLDAPProvider(cfg, name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			renderLDAPLogin(w, r, cfg, name, provider, "", http.StatusOK)
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, "GET, HEAD, POST")
			return
		}
		if err := r.ParseForm(); err != nil {
			renderLDAPLogin(w, r, cfg, name, provider, "auth.pages.ldap_credentials_required", http.StatusBadRequest)
			return
		}
		if !allowLDAPIdentityAttempt(name, r.FormValue("username")) {
			renderLDAPLogin(w, r, cfg, name, provider, "auth.pages.ldap_rate_limited", http.StatusTooManyRequests)
			return
		}
		identity, err := authenticateLDAP(r.Context(), provider, r.FormValue("username"), r.FormValue("password"))
		if err != nil {
			recordLDAPIdentityFailure(name, r.FormValue("username"))
			recordExternalAuthAudit(db, r, "ldap", name, false)
			renderLDAPLogin(w, r, cfg, name, provider, "auth.pages.ldap_invalid_credentials", http.StatusUnauthorized)
			return
		}
		clearLDAPIdentityFailures(name, r.FormValue("username"))
		if !externalAdminGroupMatch(identity.Groups, provider.AdminGroups) {
			if err := revokeExternalAdminWhenUnmapped(db, "ldap", name, identity.ExternalID); err != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
		}
		accountType := "user"
		if externalAdminGroupMatch(identity.Groups, provider.AdminGroups) {
			accountType = "server_admin"
		}
		identity.AccountType = accountType
		if accountType == "user" && !cfg.Users.Enabled {
			renderLDAPLogin(w, r, cfg, name, provider, "auth.pages.ldap_invalid_credentials", http.StatusUnauthorized)
			return
		}
		groupsJSON, _ := json.Marshal(identity.Groups)
		accountType, accountID, found, err := syncLDAPIdentity(cfg, db, provider, identity, string(groupsJSON))
		if err != nil {
			recordExternalAuthAudit(db, r, "ldap", name, false)
			renderLDAPLogin(w, r, cfg, name, provider, "auth.pages.ldap_invalid_credentials", http.StatusUnauthorized)
			return
		}
		if !found {
			if !provider.AutoRegister {
				renderLDAPLogin(w, r, cfg, name, provider, "auth.pages.ldap_invalid_credentials", http.StatusUnauthorized)
				return
			}
			key, err := externalAuthKey(cfg)
			if err != nil {
				http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
				return
			}
			transaction, _, _, _, _, err := model.CreateExternalAuthTransaction(db, "ldap", name, key)
			if err != nil || model.SetExternalAuthClientMode(db, transaction.ID, "browser") != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
			binding, err := model.GenerateUserToken()
			if err != nil || model.StageExternalAuthIdentityByID(db, transaction.ID, binding, key, identity) != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: externalPreAuthCookie, Value: binding, Path: pagePath(r, cfg, "/server/auth/external"), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(model.ExternalAuthTransactionTTL), MaxAge: int(model.ExternalAuthTransactionTTL.Seconds())})
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/external/username"), http.StatusSeeOther)
			return
		}
		recordExternalAuthAudit(db, r, "ldap", name, true)
		source := "ldap:" + name
		hasTOTP, _ := model.HasEnabledTOTP(db, accountType, accountID)
		hasPasskey, _ := model.HasPasskeys(db, accountType, accountID)
		if hasTOTP || hasPasskey {
			if err := issuePartialLogin(w, r, cfg, db, accountType, accountID, source); err != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
			}
			return
		}
		if err := issueBrowserSessionFromSource(w, r, cfg, db, accountType, accountID, "ldap", source); err != nil {
			http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
			return
		}
		target := "/users"
		if accountType == "server_admin" {
			target = "/server/" + cfg.Server.AdminPath
		}
		http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
	}
}

func renderLDAPLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, providerID string, provider config.LDAPProviderConfig, messageKey string, status int) {
	page, err := parsePublicShellPage(server.Assets, "ldap_login.tmpl")
	if err != nil {
		http.Error(w, "Directory sign-in page unavailable", http.StatusInternalServerError)
		return
	}
	view := newAuthPageView(cfg, r, "auth.pages.ldap_login_title", "auth.pages.ldap_login_description")
	view.Username = r.FormValue("username")
	if messageKey != "" {
		view.Error = i18n.Translate(view.Language, messageKey)
	}
	data := publicShellTemplateData(view, cfg, r, view.Title, view.Description)
	data["ProviderName"] = provider.DisplayName
	if provider.DisplayName == "" {
		data["ProviderName"] = providerID
	}
	data["ProviderID"] = providerID
	var body strings.Builder
	if err := executePageTemplate(&body, page, data); err != nil {
		http.Error(w, "Directory sign-in page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body.String()))
}

func authenticateLDAP(ctx context.Context, provider config.LDAPProviderConfig, username, password string) (model.ExternalAuthIdentity, error) {
	var identity model.ExternalAuthIdentity
	username = strings.TrimSpace(username)
	if username == "" || password == "" || provider.Server == "" || provider.BaseDN == "" {
		return identity, errors.New("LDAP credentials or provider settings are missing")
	}
	backoff := time.Minute
	if duration, err := time.ParseDuration(provider.BindFailureBackoff); err == nil && duration > 0 {
		backoff = duration
	}
	ldapServiceBackoff.Lock()
	if time.Now().Before(ldapServiceBackoff.until[provider.Name]) {
		ldapServiceBackoff.Unlock()
		return identity, errors.New("LDAP service bind is in backoff")
	}
	ldapServiceBackoff.Unlock()
	servers := append([]string{provider.Server}, provider.FailoverServers...)
	var lastErr error
	for _, server := range servers {
		result, err := authenticateLDAPServer(ctx, provider, server, username, password)
		if err == nil {
			ldapServiceBackoff.Lock()
			delete(ldapServiceBackoff.until, provider.Name)
			ldapServiceBackoff.Unlock()
			return result, nil
		}
		lastErr = err
		if strings.Contains(err.Error(), "service bind") {
			ldapServiceBackoff.Lock()
			ldapServiceBackoff.until[provider.Name] = time.Now().Add(backoff)
			ldapServiceBackoff.Unlock()
			break
		}
	}
	return identity, lastErr
}

func ldapFailureKey(provider, username string) string {
	return model.HashToken(strings.ToLower(strings.TrimSpace(provider)) + "\x00" + strings.ToLower(strings.TrimSpace(username)))
}

func allowLDAPIdentityAttempt(provider, username string) bool {
	key := ldapFailureKey(provider, username)
	ldapIdentityFailures.Lock()
	defer ldapIdentityFailures.Unlock()
	state := ldapIdentityFailures.items[key]
	return !time.Now().Before(state.blockedTil)
}

func recordLDAPIdentityFailure(provider, username string) {
	key := ldapFailureKey(provider, username)
	now := time.Now()
	ldapIdentityFailures.Lock()
	defer ldapIdentityFailures.Unlock()
	state := ldapIdentityFailures.items[key]
	windowStart := now.Add(-5 * time.Minute)
	failures := state.failures[:0]
	for _, failed := range state.failures {
		if failed.After(windowStart) {
			failures = append(failures, failed)
		}
	}
	state.failures = append(failures, now)
	if len(state.failures) >= 10 {
		state.blockedTil = now.Add(5 * time.Minute)
	}
	ldapIdentityFailures.items[key] = state
}

func clearLDAPIdentityFailures(provider, username string) {
	ldapIdentityFailures.Lock()
	delete(ldapIdentityFailures.items, ldapFailureKey(provider, username))
	ldapIdentityFailures.Unlock()
}

func authenticateLDAPServer(ctx context.Context, provider config.LDAPProviderConfig, server, username, password string) (model.ExternalAuthIdentity, error) {
	var identity model.ExternalAuthIdentity
	connectTimeout := 5 * time.Second
	if duration, err := time.ParseDuration(provider.ConnectTimeout); err == nil && duration > 0 {
		connectTimeout = duration
	}
	requestTimeout := 10 * time.Second
	if duration, err := time.ParseDuration(provider.RequestTimeout); err == nil && duration > 0 {
		requestTimeout = duration
	}
	if err := ctx.Err(); err != nil {
		return identity, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return identity, context.DeadlineExceeded
		}
		if remaining < connectTimeout {
			connectTimeout = remaining
		}
	}
	transport, err := ldapTLSConfig(provider, server)
	if err != nil {
		return identity, err
	}
	parsed, err := url.Parse(server)
	if err != nil || parsed.Host == "" {
		return identity, errors.New("invalid LDAP server URL")
	}
	if provider.TLSMode == "ldaps" && parsed.Scheme != "ldaps" || provider.TLSMode != "ldaps" && parsed.Scheme != "ldap" {
		return identity, errors.New("LDAP URL scheme does not match TLS mode")
	}
	if parsed.Scheme == "ldaps" {
		transport = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: false}
	}
	conn, err := ldap.DialURL(server, ldap.DialWithTLSConfig(transport), ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}))
	if err != nil {
		return identity, err
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(requestTimeout)
	if provider.TLSMode == "starttls" {
		if err := conn.StartTLS(transport); err != nil {
			return identity, err
		}
	}
	if provider.BindDN != "" {
		if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
			return identity, fmt.Errorf("service bind failed: %w", err)
		}
	}
	userFilter := provider.UserFilter
	if userFilter == "" {
		userFilter = "(uid={username})"
	}
	userFilter = strings.ReplaceAll(userFilter, "{username}", ldap.EscapeFilter(username))
	if strings.Contains(userFilter, "{username}") {
		return identity, errors.New("LDAP user filter is invalid")
	}
	search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(requestTimeout.Seconds()), false, userFilter, []string{"*", "+"}, nil)
	entries, err := conn.Search(search)
	if err != nil || len(entries.Entries) != 1 {
		return identity, errors.New("LDAP identity was not uniquely found")
	}
	entry := entries.Entries[0]
	usernameAttr := ldapAttribute(provider.Attributes, "username", "uid")
	emailAttr := ldapAttribute(provider.Attributes, "email", "mail")
	nameAttr := ldapAttribute(provider.Attributes, "display_name", "cn")
	uniqueAttr := ldapAttribute(provider.Attributes, "unique_id", "entryUUID")
	groupsAttr := ldapAttribute(provider.Attributes, "groups", "memberOf")
	uniqueID := entry.GetAttributeValue(uniqueAttr)
	if strings.EqualFold(uniqueAttr, "objectGUID") {
		uniqueID = ldapGUID(entry.GetRawAttributeValue(uniqueAttr))
	}
	if uniqueID == "" {
		return identity, errors.New("LDAP unique identity attribute is missing")
	}
	userDN := entry.DN
	groups := entry.GetAttributeValues(groupsAttr)
	if len(groups) == 0 {
		groups, err = ldapGroupDNs(conn, provider, userDN, requestTimeout)
		if err != nil {
			return identity, err
		}
	} else if provider.NestedGroups {
		groups, err = ldapNestedGroups(conn, provider, groups, requestTimeout)
		if err != nil {
			return identity, err
		}
	}
	if err := conn.Bind(userDN, password); err != nil {
		return identity, errors.New("LDAP credentials are invalid")
	}
	identity = model.ExternalAuthIdentity{ProviderType: "ldap", ProviderName: provider.Name, ExternalID: uniqueID, Username: entry.GetAttributeValue(usernameAttr), Email: entry.GetAttributeValue(emailAttr), DisplayName: entry.GetAttributeValue(nameAttr), Groups: groups}
	if identity.Username == "" {
		identity.Username = username
	}
	if identity.ExternalID == "" {
		return model.ExternalAuthIdentity{}, errors.New("LDAP unique identity attribute is missing")
	}
	return identity, nil
}

func ldapGroupDNs(conn *ldap.Conn, provider config.LDAPProviderConfig, memberDN string, timeout time.Duration) ([]string, error) {
	pageSize := provider.PageSize
	if pageSize <= 0 {
		pageSize = 500
	}
	escaped := ldap.EscapeFilter(memberDN)
	filter := "(|(member=" + escaped + ")(uniqueMember=" + escaped + "))"
	request := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(timeout.Seconds()), false, filter, []string{}, nil)
	entries, err := conn.SearchWithPaging(request, uint32(pageSize))
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(entries.Entries))
	for _, entry := range entries.Entries {
		groups = append(groups, entry.DN)
	}
	if provider.NestedGroups {
		return ldapNestedGroups(conn, provider, groups, timeout)
	}
	return groups, nil
}

func ldapNestedGroups(conn *ldap.Conn, provider config.LDAPProviderConfig, initial []string, timeout time.Duration) ([]string, error) {
	pageSize := provider.PageSize
	if pageSize <= 0 {
		pageSize = 500
	}
	seen := make(map[string]struct{}, len(initial))
	queue := append([]string(nil), initial...)
	for _, group := range initial {
		seen[group] = struct{}{}
	}
	for len(queue) > 0 {
		memberDN := queue[0]
		queue = queue[1:]
		escaped := ldap.EscapeFilter(memberDN)
		filter := "(|(member=" + escaped + ")(uniqueMember=" + escaped + "))"
		request := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(timeout.Seconds()), false, filter, []string{}, nil)
		entries, err := conn.SearchWithPaging(request, uint32(pageSize))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries.Entries {
			if _, ok := seen[entry.DN]; ok {
				continue
			}
			seen[entry.DN] = struct{}{}
			queue = append(queue, entry.DN)
		}
	}
	groups := make([]string, 0, len(seen))
	for group := range seen {
		groups = append(groups, group)
	}
	sort.Strings(groups)
	return groups, nil
}

func ldapTLSConfig(provider config.LDAPProviderConfig, server string) (*tls.Config, error) {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Hostname() == "" {
		return nil, errors.New("invalid LDAP server URL")
	}
	mode := strings.ToLower(provider.TLSMode)
	if mode == "none" {
		ip := net.ParseIP(parsed.Hostname())
		if parsed.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("plaintext LDAP is limited to localhost")
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()}, nil
	}
	if mode != "ldaps" && mode != "starttls" {
		return nil, errors.New("LDAP TLS mode must be ldaps or starttls")
	}
	verify := provider.TLSVerify
	if !verify {
		ip := net.ParseIP(parsed.Hostname())
		if parsed.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("LDAP certificate verification cannot be disabled remotely")
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !verify}, nil
}

func ldapAttribute(mapping map[string]string, key, fallback string) string {
	if value := strings.TrimSpace(mapping[key]); value != "" {
		return value
	}
	return fallback
}

func ldapGUID(value []byte) string {
	if len(value) != 16 {
		return string(value)
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%x", uint32(value[3])<<24|uint32(value[2])<<16|uint32(value[1])<<8|uint32(value[0]), uint16(value[5])<<8|uint16(value[4]), uint16(value[7])<<8|uint16(value[6]), uint16(value[8])<<8|uint16(value[9]), value[10:16])
}

func syncLDAPIdentity(cfg *config.Config, db *gorm.DB, provider config.LDAPProviderConfig, identity model.ExternalAuthIdentity, groupsJSON string) (string, uint, bool, error) {
	current, err := model.FindExternalIdentityForAccount(db, "ldap", provider.Name, identity.ExternalID, identity.AccountType)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return identity.AccountType, 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	current.GroupsJSON = groupsJSON
	if identity.AccountType == "server_admin" {
		var admin model.ServerAdmin
		if err := db.First(&admin, current.AccountID).Error; err != nil || !admin.IsActive && admin.IdentitySource != "ldap:"+provider.Name {
			return "", 0, false, errors.New("LDAP administrator is unavailable")
		}
		if !admin.IsActive {
			admin.IsActive = true
		}
		now := time.Now().UTC()
		if err := db.Model(&admin).Updates(map[string]any{"identity_source": "ldap:" + provider.Name, "external_id": identity.ExternalID, "external_groups": groupsJSON, "external_last_sync": now, "is_active": true}).Error; err != nil {
			return "", 0, false, err
		}
		if err := model.LinkExternalIdentity(db, current); err != nil {
			return "", 0, false, err
		}
		return "server_admin", admin.ID, true, nil
	}
	var user model.User
	if err := db.First(&user, current.AccountID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" {
		return "", 0, false, errors.New("LDAP user is unavailable")
	}
	roleName := externalRole(identity.Groups, provider.RoleMapping)
	var role model.ServerRole
	if err := db.Where("name = ?", roleName).First(&role).Error; err != nil {
		return "", 0, false, err
	}
	now := time.Now().UTC()
	if err := db.Model(&user).Updates(map[string]any{"identity_source": "ldap:" + provider.Name, "external_id": identity.ExternalID, "external_groups": groupsJSON, "external_last_sync": now, "role": role.Name, "role_id": role.ID}).Error; err != nil {
		return "", 0, false, err
	}
	if err := model.LinkExternalIdentity(db, current); err != nil {
		return "", 0, false, err
	}
	return "user", user.ID, true, nil
}

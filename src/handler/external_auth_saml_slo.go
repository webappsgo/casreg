package handler

import (
	"compress/flate"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// SAMLSPInitiatedLogout ends the local session and sends a signed LogoutRequest to the IdP.
func SAMLSPInitiatedLogout(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "provider")
		provider, ok := enabledSAMLProvider(cfg, name)
		if !ok || !provider.SLOEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, r, http.MethodGet)
			return
		}
		sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
		if err != nil || sp.IdentityProviderSLOURL == "" {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		accountType, accountID := "", uint(0)
		if user := middleware.GetUserFromContext(r.Context()); user != nil {
			accountType, accountID = "user", user.ID
		} else if admin := middleware.GetServerAdminFromContext(r.Context()); admin != nil {
			accountType, accountID = "server_admin", admin.ID
		}
		if accountID == 0 {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		var identity model.ExternalIdentity
		if err := db.Where("provider_type = ? AND provider_name = ? AND account_type = ? AND account_id = ?", "saml", name, accountType, accountID).First(&identity).Error; err != nil || identity.SAMLNameID == "" {
			http.Error(w, "External identity is unavailable", http.StatusConflict)
			return
		}
		requestDoc, err := sp.BuildLogoutRequestDocument(identity.SAMLNameID, identity.SAMLSessionIndex)
		if err != nil {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		requestXML, err := requestDoc.WriteToBytes()
		var logoutRequestID samlAuthnRequestID
		if err != nil || xml.Unmarshal(requestXML, &logoutRequestID) != nil || logoutRequestID.ID == "" {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		key, err := externalAuthKey(cfg)
		if err != nil {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		tx, relayState, _, _, _, err := model.CreateExternalAuthTransaction(db, "saml", name, key)
		if err != nil || model.SetExternalAuthClientMode(db, tx.ID, "browser") != nil || model.SetExternalAuthProtocolRequestID(db, tx.ID, logoutRequestID.ID) != nil {
			http.Error(w, "Single logout is unavailable", http.StatusInternalServerError)
			return
		}
		redirectURL, err := sp.BuildLogoutURLRedirect(relayState, requestDoc)
		if err != nil {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := revokeSAMLAccountSessions(db, accountType, accountID, "saml:"+name, identity.SAMLNameID, identity.SAMLSessionIndex); err != nil {
			http.Error(w, "Unable to end the local session", http.StatusInternalServerError)
			return
		}
		expireSAMLSessionCookies(w, r)
		recordExternalAuthAudit(db, r, "saml", name, true)
		http.Redirect(w, r, redirectURL, http.StatusFound)
	}
}

// SAMLLogoutCallback handles signed IdP LogoutRequests and SP LogoutResponses.
func SAMLLogoutCallback(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "provider")
		provider, ok := enabledSAMLProvider(cfg, name)
		if !ok || !provider.SLOEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			methodNotAllowed(w, r, "GET, POST")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "The logout message is invalid", http.StatusBadRequest)
			return
		}
		sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
		if err != nil {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodGet {
			samlLogoutRedirectCallback(w, r, cfg, db, name, sp)
			return
		}
		if encoded := r.Form.Get("SAMLRequest"); encoded != "" {
			logoutRequest, err := sp.ValidateEncodedLogoutRequestPOST(encoded)
			if err != nil || logoutRequest == nil || !logoutRequest.SignatureValidated || logoutRequest.ID == "" || logoutRequest.NameID == nil || logoutRequest.NameID.Value == "" {
				recordExternalAuthAudit(db, r, "saml", name, false)
				http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
				return
			}
			rawRequest, decodeErr := base64.StdEncoding.DecodeString(encoded)
			if decodeErr != nil {
				recordExternalAuthAudit(db, r, "saml", name, false)
				http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
				return
			}
			if err := terminateSAMLIdentities(db, name, logoutRequest.NameID.Value, samlLogoutSessionIndexes(rawRequest)...); err != nil {
				http.Error(w, "Unable to end the local session", http.StatusInternalServerError)
				return
			}
			responseDoc, err := sp.BuildLogoutResponseDocument(saml2.StatusCodeSuccess, logoutRequest.ID)
			if err != nil {
				http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
				return
			}
			form, err := sp.BuildLogoutResponseBodyPostFromDocument("", responseDoc)
			if err != nil {
				http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
				return
			}
			recordExternalAuthAudit(db, r, "saml", name, true)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(form)
			return
		}
		encoded := r.Form.Get("SAMLResponse")
		response, err := sp.ValidateEncodedLogoutResponsePOST(encoded)
		if err != nil || response == nil || !response.SignatureValidated || response.InResponseTo == "" || r.Form.Get("RelayState") == "" {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
			return
		}
		tx, err := model.FindExternalAuthTransactionByRequestIDHash(db, "saml", name, r.Form.Get("RelayState"))
		if err != nil || tx.ProtocolRequestID != response.InResponseTo || tx.ExpiresAt.Before(time.Now().UTC()) {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
			return
		}
		if err := db.Delete(&tx).Error; err != nil {
			http.Error(w, "Unable to complete logout", http.StatusInternalServerError)
			return
		}
		recordExternalAuthAudit(db, r, "saml", name, true)
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
	}
}

func samlLogoutRedirectCallback(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, provider string, sp *saml2.SAMLServiceProvider) {
	values := r.URL.Query()
	encodedRequest, encodedResponse := values.Get("SAMLRequest"), values.Get("SAMLResponse")
	if (encodedRequest == "") == (encodedResponse == "") || !verifySAMLRedirectSignature(r, sp, values) {
		recordExternalAuthAudit(db, r, "saml", provider, false)
		http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
		return
	}
	var relayState string
	var responseDoc *types.LogoutResponse
	if encodedRequest != "" {
		requestXML, err := decodeSAMLRedirectMessage(encodedRequest)
		var logoutRequest saml2.LogoutRequest
		if err != nil || xml.Unmarshal(requestXML, &logoutRequest) != nil || sp.ValidateDecodedLogoutRequest(&logoutRequest) != nil || logoutRequest.ID == "" || logoutRequest.NameID == nil || logoutRequest.NameID.Value == "" {
			recordExternalAuthAudit(db, r, "saml", provider, false)
			http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
			return
		}
		if err := terminateSAMLIdentities(db, provider, logoutRequest.NameID.Value, samlLogoutSessionIndexes(requestXML)...); err != nil {
			http.Error(w, "Unable to end the local session", http.StatusInternalServerError)
			return
		}
		doc, err := sp.BuildLogoutResponseDocument(saml2.StatusCodeSuccess, logoutRequest.ID)
		if err != nil {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		form, err := sp.BuildLogoutResponseBodyPostFromDocument("", doc)
		if err != nil {
			http.Error(w, "Single logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		recordExternalAuthAudit(db, r, "saml", provider, true)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(form)
		return
	}
	if err := decodeSAMLRedirectResponse(encodedResponse, &responseDoc); err != nil || responseDoc == nil || sp.ValidateDecodedLogoutResponse(responseDoc) != nil || responseDoc.InResponseTo == "" || responseDoc.Destination != sp.ServiceProviderSLOURL {
		recordExternalAuthAudit(db, r, "saml", provider, false)
		http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
		return
	}
	relayState = values.Get("RelayState")
	tx, err := model.FindExternalAuthTransactionByRequestIDHash(db, "saml", provider, relayState)
	if err != nil || tx.ProtocolRequestID != responseDoc.InResponseTo || !tx.ExpiresAt.After(time.Now().UTC()) {
		recordExternalAuthAudit(db, r, "saml", provider, false)
		http.Error(w, "The logout message is invalid", http.StatusUnauthorized)
		return
	}
	if err := db.Delete(&tx).Error; err != nil {
		http.Error(w, "Unable to complete logout", http.StatusInternalServerError)
		return
	}
	recordExternalAuthAudit(db, r, "saml", provider, true)
	http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
}

func verifySAMLRedirectSignature(r *http.Request, sp *saml2.SAMLServiceProvider, values url.Values) bool {
	signatureValue, algorithm := values.Get("Signature"), values.Get("SigAlg")
	if signatureValue == "" || algorithm != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" {
		return false
	}
	messageKey := "SAMLRequest"
	if values.Get("SAMLResponse") != "" {
		messageKey = "SAMLResponse"
	}
	parts := []string{messageKey + "=" + url.QueryEscape(values.Get(messageKey))}
	if values.Has("RelayState") {
		parts = append(parts, "RelayState="+url.QueryEscape(values.Get("RelayState")))
	}
	parts = append(parts, "SigAlg="+url.QueryEscape(algorithm))
	signed := strings.Join(parts, "&")
	if !strings.Contains(r.URL.RawQuery, "Signature=") {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(signatureValue)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(signed))
	store, ok := sp.IDPCertificateStore.(*dsig.MemoryX509CertificateStore)
	if !ok {
		return false
	}
	for _, certificate := range store.Roots {
		publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
		if ok && rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature) == nil {
			return true
		}
	}
	return false
}

func decodeSAMLRedirectMessage(encoded string) ([]byte, error) {
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	reader := flate.NewReader(strings.NewReader(string(compressed)))
	defer func() { _ = reader.Close() }()
	return io.ReadAll(io.LimitReader(reader, 2<<20))
}

func decodeSAMLRedirectResponse(encoded string, response **types.LogoutResponse) error {
	decoded, err := decodeSAMLRedirectMessage(encoded)
	if err != nil {
		return err
	}
	var value types.LogoutResponse
	if err := xml.Unmarshal(decoded, &value); err != nil {
		return err
	}
	*response = &value
	return nil
}

// SAMLAPILogout ends the current local session and optionally returns an IdP logout URL.
func SAMLAPILogout(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		name := chi.URLParam(r, "provider")
		provider, ok := enabledSAMLProvider(cfg, name)
		if !ok {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Provider is unavailable", nil)
			return
		}
		user, admin := middleware.GetUserFromContext(r.Context()), middleware.GetServerAdminFromContext(r.Context())
		accountType, accountID := "user", uint(0)
		if user != nil {
			accountID = user.ID
		} else if admin != nil {
			accountType, accountID = "server_admin", admin.ID
		}
		if accountID == 0 {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		redirectURL := ""
		var identity model.ExternalIdentity
		if provider.SLOEnabled {
			sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
			if err != nil || sp.IdentityProviderSLOURL == "" || db.Where("provider_type = ? AND provider_name = ? AND account_type = ? AND account_id = ?", "saml", name, accountType, accountID).First(&identity).Error != nil || identity.SAMLNameID == "" {
				writeError(w, r, http.StatusConflict, "SLO_UNAVAILABLE", "Single logout is unavailable", nil)
				return
			}
			doc, err := sp.BuildLogoutRequestDocument(identity.SAMLNameID, identity.SAMLSessionIndex)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "SLO_UNAVAILABLE", "Single logout is unavailable", nil)
				return
			}
			requestXML, err := doc.WriteToBytes()
			var requestID samlAuthnRequestID
			if err != nil || xml.Unmarshal(requestXML, &requestID) != nil || requestID.ID == "" {
				writeError(w, r, http.StatusServiceUnavailable, "SLO_UNAVAILABLE", "Single logout is unavailable", nil)
				return
			}
			key, err := externalAuthKey(cfg)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "SLO_UNAVAILABLE", "Single logout is unavailable", nil)
				return
			}
			tx, relay, _, _, _, err := model.CreateExternalAuthTransaction(db, "saml", name, key)
			if err != nil || model.SetExternalAuthProtocolRequestID(db, tx.ID, requestID.ID) != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to initiate logout", nil)
				return
			}
			redirectURL, err = sp.BuildLogoutURLRedirect(relay, doc)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "SLO_UNAVAILABLE", "Single logout is unavailable", nil)
				return
			}
		}
		if err := revokeSAMLAccountSessions(db, accountType, accountID, "saml:"+name, identity.SAMLNameID, identity.SAMLSessionIndex); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to end the local session", nil)
			return
		}
		expireSAMLSessionCookies(w, r)
		if provider.SLOEnabled {
			writeSuccess(w, r, http.StatusOK, map[string]string{"redirect_url": redirectURL})
		} else {
			writeSuccess(w, r, http.StatusOK, map[string]bool{"logged_out": true})
		}
	}
}

func revokeSAMLAccountSessions(db *gorm.DB, accountType string, accountID uint, source, nameID, sessionIndex string) error {
	now := time.Now().UTC()
	if accountType == "server_admin" {
		query := db.Where("admin_id = ? AND source = ?", accountID, source)
		if nameID != "" {
			query = query.Where("saml_name_id = ?", nameID)
		}
		if sessionIndex != "" {
			query = query.Where("saml_session_index = ?", sessionIndex)
		}
		return query.Delete(&model.AdminSession{}).Error
	}
	userSessions := db.Model(&model.UserSession{}).Where("user_id = ? AND source = ? AND revoked_at IS NULL", accountID, source)
	if nameID != "" {
		userSessions = userSessions.Where("saml_name_id = ?", nameID)
	}
	if sessionIndex != "" {
		userSessions = userSessions.Where("saml_session_index = ?", sessionIndex)
	}
	if err := userSessions.Update("revoked_at", now).Error; err != nil {
		return err
	}
	return db.Model(&model.Token{}).Where("user_id = ? AND source = ? AND revoked_at IS NULL", accountID, source).Update("revoked_at", now).Error
}

func samlLogoutSessionIndexes(requestXML []byte) []string {
	var request struct {
		SessionIndexes []string `xml:"SessionIndex"`
	}
	if xml.Unmarshal(requestXML, &request) != nil {
		return nil
	}
	indexes := make([]string, 0, len(request.SessionIndexes))
	for _, index := range request.SessionIndexes {
		if index = strings.TrimSpace(index); index != "" {
			indexes = append(indexes, index)
		}
	}
	return indexes
}

func terminateSAMLIdentities(db *gorm.DB, providerName, nameID string, sessionIndexes ...string) error {
	var identities []model.ExternalIdentity
	query := db.Where("provider_type = ? AND provider_name = ? AND saml_name_id = ?", "saml", providerName, nameID)
	if len(sessionIndexes) > 0 {
		query = query.Where("saml_session_index IN ?", sessionIndexes)
	}
	if err := query.Find(&identities).Error; err != nil {
		return err
	}
	for _, identity := range identities {
		index := ""
		if len(sessionIndexes) > 0 {
			index = identity.SAMLSessionIndex
		}
		if err := revokeSAMLAccountSessions(db, identity.AccountType, identity.AccountID, "saml:"+providerName, nameID, index); err != nil {
			return err
		}
	}
	return nil
}

func expireSAMLSessionCookies(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{middleware.AdminSessionCookie, middleware.UserSessionCookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
	}
}

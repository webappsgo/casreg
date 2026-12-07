package handler

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	dsigtypes "github.com/russellhaering/goxmldsig/types"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

type samlAuthnRequestID struct {
	ID string `xml:"ID,attr"`
}

var errSAMLExternalIDUnavailable = errors.New("external_id_unavailable")

type samlKeyStore struct {
	privateKey  *rsa.PrivateKey
	certificate []byte
}

func (store samlKeyStore) GetKeyPair() (*rsa.PrivateKey, []byte, error) {
	return store.privateKey, store.certificate, nil
}

// SAMLAPIStart creates a native client transaction and returns an IdP redirect URL.
func SAMLAPIStart(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		name := chi.URLParam(r, "provider")
		provider, ok := enabledSAMLProvider(cfg, name)
		if !ok {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Provider is unavailable", nil)
			return
		}
		key, err := externalAuthKey(cfg)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		transaction, requestID, _, _, _, err := model.CreateExternalAuthTransaction(db, "saml", name, key)
		if err != nil || model.SetExternalAuthClientMode(db, transaction.ID, "native") != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to start external authentication", nil)
			return
		}
		sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		document, err := sp.BuildAuthRequestDocument()
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		requestXML, err := document.WriteToBytes()
		var requestIDValue samlAuthnRequestID
		if err != nil || xml.Unmarshal(requestXML, &requestIDValue) != nil || requestIDValue.ID == "" || model.SetExternalAuthProtocolRequestID(db, transaction.ID, requestIDValue.ID) != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to start external authentication", nil)
			return
		}
		redirectURL, err := sp.BuildAuthURLRedirect(requestID, document)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]string{"redirect_url": redirectURL, "request_id": requestID})
	}
}

// SAMLBrowseStart starts an SP-initiated browser login.
func SAMLBrowseStart(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		name := chi.URLParam(r, "provider")
		provider, ok := enabledSAMLProvider(cfg, name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		key, err := externalAuthKey(cfg)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		transaction, requestID, _, _, _, err := model.CreateExternalAuthTransaction(db, "saml", name, key)
		if err != nil || model.SetExternalAuthClientMode(db, transaction.ID, "browser") != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusInternalServerError)
			return
		}
		sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		document, err := sp.BuildAuthRequestDocument()
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		requestXML, err := document.WriteToBytes()
		var requestIDValue samlAuthnRequestID
		if err != nil || xml.Unmarshal(requestXML, &requestIDValue) != nil || requestIDValue.ID == "" || model.SetExternalAuthProtocolRequestID(db, transaction.ID, requestIDValue.ID) != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusInternalServerError)
			return
		}
		location, err := sp.BuildAuthURLRedirect(requestID, document)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, location, http.StatusFound)
	}
}

// SAMLACS validates signed assertions and completes browser/native transactions.
func SAMLACS(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	page, pageErr := parsePublicShellPage(server.Assets, "external_username.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "provider")
		provider, ok := enabledSAMLProvider(cfg, name)
		if !ok || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 6<<20)
		if err := r.ParseForm(); err != nil {
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				http.Error(w, "The SAML response is too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "The SAML response is invalid", http.StatusBadRequest)
			return
		}
		encodedResponse := r.Form.Get("SAMLResponse")
		relayState := r.Form.Get("RelayState")
		if encodedResponse == "" {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The SAML response is invalid", http.StatusBadRequest)
			return
		}
		if len(encodedResponse) > 5<<20 {
			http.Error(w, "The SAML response is too large", http.StatusRequestEntityTooLarge)
			return
		}
		sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
		if err != nil {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		transaction, txErr := model.FindExternalAuthTransactionByRequestIDHash(db, "saml", name, relayState)
		idpInitiated := errors.Is(txErr, gorm.ErrRecordNotFound) || txErr != nil
		if idpInitiated {
			if !provider.AllowIDPInitiated {
				recordExternalAuthAudit(db, r, "saml", name, false)
				http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
				return
			}
			key, keyErr := externalAuthKey(cfg)
			if keyErr != nil {
				http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
				return
			}
			transaction, _, _, _, _, txErr = model.CreateExternalAuthTransaction(db, "saml", name, key)
			if txErr != nil {
				http.Error(w, "External sign-in is unavailable", http.StatusInternalServerError)
				return
			}
			_ = model.SetExternalAuthClientMode(db, transaction.ID, "browser")
		}
		rawResponse, err := base64.StdEncoding.DecodeString(encodedResponse)
		var base types.UnverifiedBaseResponse
		if err != nil || xml.Unmarshal(rawResponse, &base) != nil || base.Version != "2.0" || base.Destination != sp.AssertionConsumerServiceURL {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
			return
		}
		if idpInitiated {
			if base.InResponseTo != "" {
				recordExternalAuthAudit(db, r, "saml", name, false)
				http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
				return
			}
		} else if base.InResponseTo != transaction.ProtocolRequestID || transaction.ProtocolRequestID == "" {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
			return
		}
		info, err := sp.RetrieveAssertionInfo(encodedResponse)
		if err != nil || info.WarningInfo == nil || info.WarningInfo.InvalidTime || info.WarningInfo.NotInAudience || !samlAssertionIsSigned(info) {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
			return
		}
		if !idpInitiated && !assertionInResponseToMatches(info, transaction.ProtocolRequestID) {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
			return
		}
		assertionID, assertionExpiry := samlAssertionReplayData(info)
		if assertionID == "" || model.ConsumeSAMLAssertionID(db, assertionID, assertionExpiry) != nil {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "The SAML response is invalid", http.StatusUnauthorized)
			return
		}
		identity, err := samlIdentity(provider, name, info, cfg.Users.Enabled)
		if err != nil {
			reason := "identity_invalid"
			if errors.Is(err, errSAMLExternalIDUnavailable) {
				reason = "external_id_unavailable"
			}
			recordExternalAuthAuditReason(db, r, "saml", name, false, reason)
			http.Error(w, "External account cannot sign in", http.StatusForbidden)
			return
		}
		identity.SAMLNameID = info.NameID
		identity.SAMLSessionIndex = info.SessionIndex
		if !externalAdminGroupMatch(identity.Groups, provider.AdminGroups) {
			if err := revokeExternalAdminWhenUnmapped(db, "saml", name, identity.ExternalID); err != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
		}
		if externalAdminGroupMatch(identity.Groups, provider.AdminGroups) {
			identity.AccountType = "server_admin"
		} else {
			identity.AccountType = "user"
		}
		groupsJSON, _ := json.Marshal(identity.Groups)
		accountType, accountID, found, err := syncSAMLIdentity(cfg, db, provider, identity, string(groupsJSON))
		if err != nil {
			recordExternalAuthAudit(db, r, "saml", name, false)
			http.Error(w, "External account cannot sign in", http.StatusForbidden)
			return
		}
		key, err := externalAuthKey(cfg)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		binding, err := model.GenerateUserToken()
		if err != nil {
			http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
			return
		}
		if !found {
			if !provider.AutoRegister {
				recordExternalAuthAudit(db, r, "saml", name, false)
				http.Error(w, "External account is not provisioned", http.StatusForbidden)
				return
			}
			if idpInitiated {
				identity.AccountType = accountType
				if model.StageExternalAuthIdentityByID(db, transaction.ID, binding, key, identity) != nil {
					http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
					return
				}
			} else if model.StageExternalAuthIdentityByID(db, transaction.ID, binding, key, identity) != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: externalPreAuthCookie, Value: binding, Path: pagePath(r, cfg, "/server/auth/external"), HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(model.ExternalAuthTransactionTTL), MaxAge: int(model.ExternalAuthTransactionTTL.Seconds())})
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/external/username"), http.StatusSeeOther)
			return
		}
		if idpInitiated {
			transaction.ClientMode = "browser"
		}
		if _, err := model.CompleteExternalAuthTransactionByID(db, transaction.ID, accountType, accountID); err != nil {
			http.Error(w, "The SAML response is invalid", http.StatusBadRequest)
			return
		}
		recordExternalAuthAudit(db, r, "saml", name, true)
		if transaction.ClientMode == "browser" {
			source := "saml:" + name
			hasTOTP, _ := model.HasEnabledTOTP(db, accountType, accountID)
			hasPasskey, _ := model.HasPasskeys(db, accountType, accountID)
			if hasTOTP || hasPasskey {
				_ = issuePartialLogin(w, r, cfg, db, accountType, accountID, source)
				return
			}
			if err := issueBrowserSessionFromSource(w, r, cfg, db, accountType, accountID, "saml", source, identity.SAMLNameID, identity.SAMLSessionIndex); err != nil {
				http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
				return
			}
			target := "/users"
			if accountType == "server_admin" {
				target = "/server/" + cfg.Server.AdminPath
			}
			http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
			return
		}
		if pageErr != nil {
			http.Error(w, "External sign-in page unavailable", http.StatusInternalServerError)
			return
		}
		renderExternalAuthComplete(w, r, cfg, page)
	}
}

// SAMLMetadata publishes SP metadata for an enabled provider.
func SAMLMetadata(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD")
			return
		}
		provider, ok := enabledSAMLProvider(cfg, chi.URLParam(r, "provider"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		sp, err := samlServiceProvider(r.Context(), cfg, db, provider, r)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		metadata, err := sp.MetadataWithSLO(168)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
			return
		}
		if provider.AutoGenerateCert {
			key, keyErr := externalAuthKey(cfg)
			if keyErr != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
				return
			}
			state, stateErr := model.GetSAMLServiceProviderKeyState(db, provider.Name, key)
			if stateErr != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
				return
			}
			if state.NextCertificatePEM != "" {
				block, _ := pem.Decode([]byte(state.NextCertificatePEM))
				if block == nil {
					writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Provider is unavailable", nil)
					return
				}
				metadata.SPSSODescriptor.KeyDescriptors = append(metadata.SPSSODescriptor.KeyDescriptors, types.KeyDescriptor{Use: "signing", KeyInfo: dsigtypes.KeyInfo{X509Data: dsigtypes.X509Data{X509Certificates: []dsigtypes.X509Certificate{{Data: base64.StdEncoding.EncodeToString(block.Bytes)}}}}})
			}
		}
		body, err := xml.MarshalIndent(metadata, "", "  ")
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Metadata is unavailable", nil)
			return
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(append([]byte(xml.Header), body...))
		}
	}
}

// SAMLAPIExchange consumes the SAML native client's single-use completion code.
func SAMLAPIExchange(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		name := chi.URLParam(r, "provider")
		if _, ok := enabledSAMLProvider(cfg, name); !ok {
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
			writeError(w, r, http.StatusGone, "REQUEST_EXPIRED", "Authentication request expired", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Authentication request is invalid", nil)
			return
		}
		if accountType == "pending" {
			writeSuccess(w, r, http.StatusAccepted, map[string]string{"status": "pending"})
			return
		}
		writeExternalAPIAuthentication(w, r, cfg, db, accountType, accountID, "saml:"+name)
	}
}

func samlServiceProvider(ctx context.Context, cfg *config.Config, db *gorm.DB, provider config.SAMLProviderConfig, request ...*http.Request) (*saml2.SAMLServiceProvider, error) {
	return defaultSAMLProviderService.get(ctx, cfg, db, provider, request...)
}

func buildSAMLServiceProvider(ctx context.Context, cfg *config.Config, db *gorm.DB, provider config.SAMLProviderConfig, request *http.Request) (*saml2.SAMLServiceProvider, error) {
	metadataBytes, err := samlIDPMetadata(ctx, provider)
	if err != nil {
		return nil, err
	}
	var metadata types.EntityDescriptor
	if err := xml.Unmarshal(metadataBytes, &metadata); err != nil || metadata.EntityID == "" || metadata.IDPSSODescriptor == nil {
		return nil, errors.New("invalid SAML IdP metadata")
	}
	var ssoURL, sloURL string
	for _, service := range metadata.IDPSSODescriptor.SingleSignOnServices {
		if service.Binding == saml2.BindingHttpRedirect && service.Location != "" {
			ssoURL = service.Location
			break
		}
	}
	for _, service := range metadata.IDPSSODescriptor.SingleLogoutServices {
		if service.Binding == saml2.BindingHttpRedirect && service.Location != "" {
			sloURL = service.Location
			break
		}
	}
	if ssoURL == "" {
		return nil, errors.New("SAML IdP does not publish a Redirect SSO endpoint")
	}
	certificates := make([]*x509.Certificate, 0)
	for _, descriptor := range metadata.IDPSSODescriptor.KeyDescriptors {
		if descriptor.Use != "" && descriptor.Use != "signing" {
			continue
		}
		for _, encoded := range descriptor.KeyInfo.X509Data.X509Certificates {
			der, err := base64.StdEncoding.DecodeString(encoded.Data)
			if err != nil {
				continue
			}
			certificate, err := x509.ParseCertificate(der)
			if err == nil {
				certificates = append(certificates, certificate)
			}
		}
	}
	if len(certificates) == 0 {
		return nil, errors.New("SAML IdP signing certificate is missing")
	}
	entityID := provider.SPEntityID
	if entityID == "" {
		entityID, err = externalAuthAbsoluteURL(request, cfg, "/server/auth/saml/"+url.PathEscape(provider.Name)+"/metadata")
		if err != nil {
			return nil, err
		}
	}
	acsURL := provider.ACSURL
	if acsURL == "" {
		acsURL, err = externalAuthAbsoluteURL(request, cfg, "/server/auth/saml/"+url.PathEscape(provider.Name)+"/acs")
		if err != nil {
			return nil, err
		}
	}
	sloCallback, err := externalAuthAbsoluteURL(request, cfg, "/server/auth/saml/"+url.PathEscape(provider.Name)+"/slo/callback")
	if err != nil {
		return nil, err
	}
	keyStore, err := samlSPKeyStore(cfg, db, provider)
	if err != nil {
		return nil, err
	}
	if provider.AutoGenerateCert && (provider.SPCertPEM != "" || provider.SPPrivateKeyPEM != "") {
		if err := config.WriteAdminSecuritySettings(cfg.ConfigDir, map[string]any{"auth": map[string]any{"saml": map[string]any{"providers": []any{map[string]any{"name": provider.Name, "auto_generate_cert": true, "sp_cert_pem": "", "sp_private_key_pem": ""}}}}}); err != nil {
			return nil, fmt.Errorf("clear legacy plaintext SAML key configuration: %w", err)
		}
	}
	sp := &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL: ssoURL, IdentityProviderSLOURL: provider.IDPSLOURL,
		IdentityProviderIssuer: metadata.EntityID, AssertionConsumerServiceURL: acsURL,
		ServiceProviderSLOURL: sloCallback, ServiceProviderIssuer: entityID,
		SignAuthnRequests: provider.SignRequests, AudienceURI: entityID,
		IDPCertificateStore: &dsig.MemoryX509CertificateStore{Roots: certificates},
		NameIdFormat:        provider.NameIDFormat, Clock: dsig.NewFakeClockAt(time.Now().Add(-samlClockSkew(provider))),
		SPKeyStore: keyStore, AllowMissingAttributes: false,
	}
	if sp.IdentityProviderSLOURL == "" {
		sp.IdentityProviderSLOURL = sloURL
	}
	if provider.ClockSkew == "" {
		sp.Clock = dsig.NewFakeClockAt(time.Now().Add(-2 * time.Minute))
	}
	return sp, nil
}

func samlIDPMetadata(ctx context.Context, provider config.SAMLProviderConfig) ([]byte, error) {
	if provider.IDPMetadataXML != "" {
		if len(provider.IDPMetadataXML) > 2<<20 {
			return nil, errors.New("SAML IdP metadata exceeds size limit")
		}
		return []byte(provider.IDPMetadataXML), nil
	}
	parsed, err := url.Parse(provider.IDPMetadataURL)
	if err != nil || parsed.Host == "" || parsed.Scheme != "https" {
		return nil, errors.New("SAML metadata URL must use HTTPS")
	}
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("SAML metadata endpoint returned an error")
	}
	return io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
}

func samlSPKeyStore(cfg *config.Config, db *gorm.DB, provider config.SAMLProviderConfig) (dsig.X509KeyStore, error) {
	var certPEM, keyPEM []byte
	if provider.AutoGenerateCert {
		key, err := externalAuthKey(cfg)
		if err != nil {
			return nil, err
		}
		certificate, privateKey, err := model.GetOrCreateSAMLServiceProviderKeyFromPEM(db, provider.Name, key, provider.CertExpiryDays, provider.SPCertPEM, provider.SPPrivateKeyPEM)
		if err != nil {
			return nil, err
		}
		certPEM, keyPEM = []byte(certificate), []byte(privateKey)
	} else if provider.SPCertPEM != "" || provider.SPPrivateKeyPEM != "" {
		return nil, errors.New("plaintext SAML SP key configuration is not supported")
	} else {
		certificatePath, err := safeSAMLConfiguredPath(cfg.ConfigDir, provider.SPCertPath, false)
		if err != nil {
			return nil, err
		}
		privateKeyPath, err := safeSAMLConfiguredPath(cfg.ConfigDir, provider.SPKeyPath, true)
		if err != nil {
			return nil, err
		}
		certPEM, err = os.ReadFile(certificatePath)
		if err != nil {
			return nil, err
		}
		keyPEM, err = os.ReadFile(privateKeyPath)
		if err != nil {
			return nil, err
		}
	}
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, errors.New("SAML SP keypair is invalid")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		parsed, pkcs8Err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if pkcs8Err != nil {
			return nil, err
		}
		var ok bool
		privateKey, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("SAML SP key must be RSA")
		}
	}
	if err := privateKey.Validate(); err != nil || !privateKey.PublicKey.Equal(certificate.PublicKey) {
		return nil, errors.New("SAML SP certificate and key do not match")
	}
	return samlKeyStore{privateKey: privateKey, certificate: certBlock.Bytes}, nil
}

func safeSAMLConfiguredPath(configDir, configuredPath string, private bool) (string, error) {
	if strings.TrimSpace(configuredPath) == "" || strings.TrimSpace(configDir) == "" {
		return "", errors.New("SAML certificate paths are required")
	}
	path := configuredPath
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, "ssl", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("SAML certificate paths must be regular files")
	}
	if private && info.Mode().Perm() != 0o600 {
		if err := os.Chmod(path, 0o600); err != nil {
			return "", err
		}
	}
	return path, nil
}

func validateSAMLPEMKeyPair(certPEM, keyPEM []byte) error {
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil || certBlock.Type != "CERTIFICATE" {
		return errors.New("SAML SP keypair is invalid")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return errors.New("SAML SP certificate is invalid")
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		parsed, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return errors.New("SAML SP private key is invalid")
		}
		var ok bool
		privateKey, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return errors.New("SAML SP key must be RSA")
		}
	}
	if privateKey.Validate() != nil || !privateKey.PublicKey.Equal(certificate.PublicKey) {
		return errors.New("SAML SP private key does not match certificate")
	}
	return nil
}

func samlClockSkew(provider config.SAMLProviderConfig) time.Duration {
	if duration, err := time.ParseDuration(provider.ClockSkew); err == nil && duration >= 0 && duration <= 10*time.Minute {
		return duration
	}
	return 2 * time.Minute
}

func samlAssertionIsSigned(info *saml2.AssertionInfo) bool {
	if info == nil || len(info.Assertions) == 0 {
		return false
	}
	if info.ResponseSignatureValidated {
		return true
	}
	for _, assertion := range info.Assertions {
		if !assertion.SignatureValidated {
			return false
		}
	}
	return true
}

func assertionInResponseToMatches(info *saml2.AssertionInfo, requestID string) bool {
	if info == nil || requestID == "" || len(info.Assertions) == 0 {
		return false
	}
	for _, assertion := range info.Assertions {
		if assertion.Subject == nil || assertion.Subject.SubjectConfirmation == nil || assertion.Subject.SubjectConfirmation.SubjectConfirmationData == nil || assertion.Subject.SubjectConfirmation.SubjectConfirmationData.InResponseTo != requestID {
			return false
		}
	}
	return true
}

func samlAssertionReplayData(info *saml2.AssertionInfo) (string, time.Time) {
	if info == nil || len(info.Assertions) == 0 || info.Assertions[0].Conditions == nil {
		return "", time.Time{}
	}
	assertion := info.Assertions[0]
	expiresAt, err := time.Parse(time.RFC3339, assertion.Conditions.NotOnOrAfter)
	if err != nil {
		return "", time.Time{}
	}
	return assertion.ID, expiresAt
}

func samlIdentity(provider config.SAMLProviderConfig, name string, info *saml2.AssertionInfo, usersEnabled bool) (model.ExternalAuthIdentity, error) {
	attribute := func(key, fallback string) string {
		claim := provider.AttributeMapping[key]
		if claim == "" {
			claim = fallback
		}
		if value, ok := info.Values[claim]; ok && len(value.Values) > 0 {
			return strings.TrimSpace(value.Values[0].Value)
		}
		return ""
	}
	externalID := ""
	if mapping := strings.TrimSpace(provider.AttributeMapping["external_id"]); mapping != "" {
		externalID = attribute("external_id", "")
		if externalID == "" {
			return model.ExternalAuthIdentity{}, errSAMLExternalIDUnavailable
		}
	} else if info.NameIDFormat == "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" {
		externalID = strings.TrimSpace(info.NameID)
	} else {
		return model.ExternalAuthIdentity{}, errSAMLExternalIDUnavailable
	}
	username := attribute("username", "username")
	if username == "" {
		username = attribute("email", "email")
	}
	if externalID == "" || username == "" || !usersEnabled && !externalAdminGroupMatch(samlAttributeValues(info, provider.AttributeMapping["groups"]), provider.AdminGroups) {
		return model.ExternalAuthIdentity{}, errors.New("required SAML identity fields are missing")
	}
	return model.ExternalAuthIdentity{ProviderType: "saml", ProviderName: name, ExternalID: externalID, Username: username, Email: attribute("email", "email"), DisplayName: attribute("name", "displayName"), Groups: samlAttributeValues(info, provider.AttributeMapping["groups"])}, nil
}

func samlAttributeValues(info *saml2.AssertionInfo, name string) []string {
	if name == "" || info == nil {
		return []string{}
	}
	values := info.Values[name]
	result := make([]string, 0, len(values.Values))
	for _, value := range values.Values {
		if trimmed := strings.TrimSpace(value.Value); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func syncSAMLIdentity(cfg *config.Config, db *gorm.DB, provider config.SAMLProviderConfig, identity model.ExternalAuthIdentity, groupsJSON string) (string, uint, bool, error) {
	current, err := model.FindExternalIdentityForAccount(db, "saml", provider.Name, identity.ExternalID, identity.AccountType)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return identity.AccountType, 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	current.GroupsJSON = groupsJSON
	current.SAMLNameID = identity.SAMLNameID
	current.SAMLSessionIndex = identity.SAMLSessionIndex
	if identity.AccountType == "server_admin" {
		var admin model.ServerAdmin
		if err := db.First(&admin, current.AccountID).Error; err != nil || !admin.IsActive && admin.IdentitySource != "saml:"+provider.Name {
			return "", 0, false, errors.New("SAML administrator is unavailable")
		}
		now := time.Now().UTC()
		if err := db.Model(&admin).Updates(map[string]any{"identity_source": "saml:" + provider.Name, "external_id": identity.ExternalID, "external_groups": groupsJSON, "external_last_sync": now, "is_active": true}).Error; err != nil {
			return "", 0, false, err
		}
		if err := model.LinkExternalIdentity(db, current); err != nil {
			return "", 0, false, err
		}
		return "server_admin", admin.ID, true, nil
	}
	var user model.User
	if err := db.First(&user, current.AccountID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" {
		return "", 0, false, errors.New("SAML user is unavailable")
	}
	roleName := externalRole(identity.Groups, provider.RoleMapping)
	var role model.ServerRole
	if err := db.Where("name = ?", roleName).First(&role).Error; err != nil {
		return "", 0, false, err
	}
	now := time.Now().UTC()
	if err := db.Model(&user).Updates(map[string]any{"identity_source": "saml:" + provider.Name, "external_id": identity.ExternalID, "external_groups": groupsJSON, "external_last_sync": now, "role": role.Name, "role_id": role.ID}).Error; err != nil {
		return "", 0, false, err
	}
	if err := model.LinkExternalIdentity(db, current); err != nil {
		return "", 0, false, err
	}
	return "user", user.ID, true, nil
}

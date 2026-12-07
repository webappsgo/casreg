package model

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func externalAuthTransactionDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "external-auth-transactions.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&ExternalAuthTransaction{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestExternalAuthTransactionLifecycle(t *testing.T) {
	db := externalAuthTransactionDB(t)
	key := make([]byte, 32)
	transaction, requestID, state, nonce, verifier, err := CreateExternalAuthTransaction(db, "oidc", "workforce", key)
	if err != nil {
		t.Fatal(err)
	}
	if len(requestID) != 43 || len(state) != 43 || len(nonce) != 43 || len(verifier) != 43 {
		t.Fatalf("request ID/state/nonce/verifier lengths = %d/%d/%d/%d; want 43 each", len(requestID), len(state), len(nonce), len(verifier))
	}
	if transaction.RequestIDHash == requestID || transaction.StateHash == state || transaction.NonceHash != HashToken(nonce) {
		t.Fatal("transaction stored a raw request secret or omitted the nonce hash")
	}
	if challenge := ExternalAuthPKCEChallenge(verifier); challenge == "" || challenge == verifier {
		t.Fatal("PKCE challenge was not derived from the verifier")
	}
	stored := ExternalAuthTransaction{}
	if err := db.First(&stored, transaction.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.PKCEVerifierCiphertext == "" || stored.PKCEVerifierCiphertext == verifier {
		t.Fatal("transaction did not store the PKCE verifier as ciphertext")
	}
	verifier, err = stored.ExternalAuthPKCEVerifier(key)
	if err != nil || len(verifier) != 43 {
		t.Fatalf("PKCE verifier length=%d error=%v; want 43 and no error", len(verifier), err)
	}
	wrongKey := make([]byte, 32)
	wrongKey[0] = 1
	if _, err := stored.ExternalAuthPKCEVerifier(wrongKey); err == nil {
		t.Fatal("transaction decrypted with the wrong key")
	}
	identity := ExternalAuthIdentity{ProviderType: "oidc", ProviderName: "workforce", ExternalID: "subject-1", Username: "alice", Groups: []string{"users"}, AccountType: "user"}
	if err := StageExternalAuthIdentity(db, requestID, "browser-secret", key, identity); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&stored, transaction.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.IdentityCiphertext == "" || stored.IdentityCiphertext == identity.ExternalID {
		t.Fatal("staged provider identity was not encrypted")
	}
	loaded, err := LoadStagedExternalAuthIdentity(db, requestID, "browser-secret", key)
	if err != nil || loaded.ExternalID != identity.ExternalID {
		t.Fatalf("staged identity=%+v error=%v", loaded, err)
	}
	if _, err := LoadStagedExternalAuthIdentity(db, requestID, "other-browser", key); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("unbound browser identity error=%v; want invalid transaction", err)
	}
	found, err := FindExternalAuthTransactionByState(db, "oidc", "workforce", state)
	if err != nil || found.ID != transaction.ID {
		t.Fatalf("state lookup returned id=%d, err=%v; want id %d", found.ID, err, transaction.ID)
	}
	if _, err := FindExternalAuthTransactionByState(db, "oidc", "other", state); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("wrong provider lookup error=%v; want invalid transaction", err)
	}
	if kind, id, err := ConsumeExternalAuthTransaction(db, requestID, ""); err != nil || kind != "pending" || id != 0 {
		t.Fatalf("pending exchange = %q/%d, %v", kind, id, err)
	}
	code, err := CompleteExternalAuthTransaction(db, requestID, "user", 42)
	if err != nil {
		t.Fatal(err)
	}
	kind, id, err := ConsumeExternalAuthTransaction(db, requestID, code)
	if err != nil || kind != "user" || id != 42 {
		t.Fatalf("completed exchange = %q/%d, %v; want user/42", kind, id, err)
	}
	if _, _, err := ConsumeExternalAuthTransaction(db, requestID, code); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("replayed exchange error=%v; want invalid transaction", err)
	}
}

func TestExternalAuthTransactionBadCodeConsumesTransaction(t *testing.T) {
	db := externalAuthTransactionDB(t)
	transaction, requestID, _, _, _, err := CreateExternalAuthTransaction(db, "saml", "corporate", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompleteExternalAuthTransaction(db, requestID, "server_admin", 7); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ConsumeExternalAuthTransaction(db, requestID, "wrong-code"); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("bad code exchange error=%v; want invalid transaction", err)
	}
	var saved ExternalAuthTransaction
	if err := db.First(&saved, transaction.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Status != "failed" || saved.CompletionCodeHash != "" {
		t.Fatalf("bad code left transaction status=%q or code hash set", saved.Status)
	}
}

func TestExternalAuthTransactionExpiresAndRejectsUnsupportedProvider(t *testing.T) {
	db := externalAuthTransactionDB(t)
	if _, _, _, _, _, err := CreateExternalAuthTransaction(db, "ldap", "directory", make([]byte, 32)); err != nil {
		t.Fatalf("LDAP browser handoff transaction error=%v; want success", err)
	}
	transaction, requestID, state, _, _, err := CreateExternalAuthTransaction(db, "oidc", "workforce", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&transaction).Update("expires_at", time.Now().UTC().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := FindExternalAuthTransactionByState(db, "oidc", "workforce", state); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("expired state lookup error=%v; want invalid transaction", err)
	}
	if _, _, err := ConsumeExternalAuthTransaction(db, requestID, ""); !errors.Is(err, ErrExternalAuthTransactionExpired) || !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("expired exchange error=%v; want expired invalid transaction", err)
	}
}

func TestExternalAuthTransactionClientModeAndSAMLRequestLookup(t *testing.T) {
	db := externalAuthTransactionDB(t)
	transaction, _, _, _, _, err := CreateExternalAuthTransaction(db, "saml", "corporate", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := SetExternalAuthClientMode(db, transaction.ID, "browser"); err != nil {
		t.Fatalf("set browser client mode: %v", err)
	}
	if err := SetExternalAuthProtocolRequestID(db, transaction.ID, "saml-request-1"); err != nil {
		t.Fatalf("set SAML request ID: %v", err)
	}
	found, err := FindExternalAuthTransactionByRequestID(db, "corporate", "saml-request-1")
	if err != nil || found.ID != transaction.ID || found.ClientMode != "browser" {
		t.Fatalf("SAML request lookup = id %d, mode %q, error %v", found.ID, found.ClientMode, err)
	}
	for _, test := range []struct {
		name string
		call func() error
	}{
		{"zero transaction ID", func() error { return SetExternalAuthClientMode(db, 0, "browser") }},
		{"invalid client mode", func() error { return SetExternalAuthClientMode(db, transaction.ID, "other") }},
		{"empty protocol request ID", func() error { return SetExternalAuthProtocolRequestID(db, transaction.ID, "") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); !errors.Is(err, ErrExternalAuthTransaction) {
				t.Fatalf("error = %v, want invalid transaction", err)
			}
		})
	}
	if _, err := FindExternalAuthTransactionByRequestID(db, "other", "saml-request-1"); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("wrong provider lookup error = %v", err)
	}
	if _, err := FindExternalAuthTransactionByRequestID(db, "corporate", "missing"); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("missing request lookup error = %v", err)
	}
}

func TestExternalAuthTransactionRequestHashLookupAndLDAPBrowserBinding(t *testing.T) {
	db := externalAuthTransactionDB(t)
	key := make([]byte, 32)
	identity := ExternalAuthIdentity{
		ProviderType: "ldap", ProviderName: "directory", ExternalID: "entry-1",
		Username: "alice", Email: "alice@example.test", Groups: []string{"users"}, AccountType: "user",
	}
	transaction, requestID, _, _, _, err := CreateExternalAuthTransaction(db, "ldap", "directory", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := StageExternalAuthIdentityForRequest(db, "ldap", "directory", requestID, key, identity); err != nil {
		t.Fatalf("stage LDAP API identity: %v", err)
	}
	found, err := FindExternalAuthTransactionByRequestIDHash(db, "ldap", "directory", requestID)
	if err != nil || found.ID != transaction.ID {
		t.Fatalf("request hash lookup = id %d, error %v", found.ID, err)
	}
	if found.RequestIDHash == requestID {
		t.Fatal("request lookup stored or returned the raw request ID")
	}
	if err := BindExternalAuthBrowser(db, requestID, "pre-auth-binding"); err != nil {
		t.Fatalf("bind first browser: %v", err)
	}
	if err := BindExternalAuthBrowser(db, requestID, "another-binding"); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("second browser binding error = %v, want invalid transaction", err)
	}
	pending, err := FindPendingExternalAuthByBrowserBinding(db, "pre-auth-binding")
	if err != nil || pending.ID != transaction.ID {
		t.Fatalf("browser binding lookup = id %d, error %v", pending.ID, err)
	}
	loaded, err := LoadStagedExternalAuthIdentity(db, requestID, "pre-auth-binding", key)
	if err != nil || loaded.ExternalID != identity.ExternalID || loaded.Email != identity.Email {
		t.Fatalf("bound identity = %+v, error %v", loaded, err)
	}
	if _, err := FindExternalAuthTransactionByRequestIDHash(db, "oidc", "directory", requestID); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("wrong protocol request hash lookup error = %v", err)
	}
	if _, err := FindExternalAuthTransactionByRequestIDHash(db, "ldap", "other", requestID); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("wrong provider request hash lookup error = %v", err)
	}
}

func TestExternalAuthTransactionStateAndIDStagingForBrowser(t *testing.T) {
	db := externalAuthTransactionDB(t)
	key := make([]byte, 32)
	identity := ExternalAuthIdentity{
		ProviderType: "oidc", ProviderName: "workforce", ExternalID: "subject-2",
		Username: "bob", DisplayName: "Bob", AccountType: "server_admin",
	}
	stateTransaction, _, state, _, _, err := CreateExternalAuthTransaction(db, "oidc", "workforce", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := StageExternalAuthIdentityByState(db, "oidc", "workforce", state, "state-browser", key, identity); err != nil {
		t.Fatalf("stage identity by state: %v", err)
	}
	stateBound, loaded, err := LoadStagedExternalAuthIdentityByBinding(db, "state-browser", key)
	if err != nil || stateBound.ID != stateTransaction.ID || loaded.ExternalID != identity.ExternalID || loaded.AccountType != identity.AccountType {
		t.Fatalf("state staged identity = id %d, identity %+v, error %v", stateBound.ID, loaded, err)
	}
	if err := StageExternalAuthIdentityByState(db, "oidc", "wrong-provider", state, "other-browser", key, identity); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("state staging with mismatched provider error = %v", err)
	}

	idTransaction, requestID, _, _, _, err := CreateExternalAuthTransaction(db, "ldap", "directory", key)
	if err != nil {
		t.Fatal(err)
	}
	idIdentity := ExternalAuthIdentity{
		ProviderType: "ldap", ProviderName: "directory", ExternalID: "entry-2",
		Username: "carol", AccountType: "user",
	}
	if err := StageExternalAuthIdentityByID(db, idTransaction.ID, "id-browser", key, idIdentity); err != nil {
		t.Fatalf("stage identity by transaction ID: %v", err)
	}
	transactionByBinding, identityByBinding, err := LoadStagedExternalAuthIdentityByBinding(db, "id-browser", key)
	if err != nil || transactionByBinding.ID != idTransaction.ID || identityByBinding.ExternalID != idIdentity.ExternalID {
		t.Fatalf("ID staged identity = id %d, identity %+v, error %v", transactionByBinding.ID, identityByBinding, err)
	}
	code, err := CompleteExternalAuthTransactionByID(db, idTransaction.ID, "user", 73)
	if err != nil || code == "" {
		t.Fatalf("complete browser transaction by ID returned code %t, error %v", code != "", err)
	}
	if _, err := CompleteExternalAuthTransactionByID(db, idTransaction.ID, "user", 73); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("repeated browser completion error = %v", err)
	}
	if _, _, err := LoadStagedExternalAuthIdentityByBinding(db, "id-browser", key); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("completed transaction still exposed staged identity: %v", err)
	}
	if _, err := FindExternalAuthTransactionByRequestIDHash(db, "ldap", "directory", requestID); !errors.Is(err, ErrExternalAuthTransaction) {
		t.Fatalf("completed request hash lookup error = %v", err)
	}
}

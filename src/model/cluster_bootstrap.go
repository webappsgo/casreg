package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

const clusterBootstrapVersion byte = 1

var clusterBootstrapFields = map[string]struct{}{
	"database.password_encrypted": {},
	"database.url_encrypted":      {},
	"cache.password_encrypted":    {},
	"cache.url_encrypted":         {},
	"encryption.key_encrypted":    {},
	"secrets.encrypted":           {},
	"tls_files.encrypted":         {},
}

// ClusterBootstrapCipher encrypts bootstrap fields with one token-derived key.
type ClusterBootstrapCipher struct {
	key      []byte
	cluster  string
	hostname string
}

// NewClusterBootstrapCipher derives the PART 34 transfer key from a join token.
func NewClusterBootstrapCipher(token, clusterID, hostname string) (*ClusterBootstrapCipher, error) {
	if !validBootstrapCredential(token) || !validClusterBootstrapContext(clusterID, hostname) {
		return nil, errors.New("cluster bootstrap context is invalid")
	}
	hostname, err := NormalizeClusterHostname(hostname)
	if err != nil {
		return nil, errors.New("cluster bootstrap context is invalid")
	}
	saltHash := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), saltHash[:16], 3, 64*1024, 4, 32)
	return &ClusterBootstrapCipher{key: key, cluster: clusterID, hostname: hostname}, nil
}

func validBootstrapCredential(value string) bool {
	if validJoinTokenFormat(value) {
		return true
	}
	if len(value) < 64 || len(value) > 512 {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

// EncryptField returns the standard-base64 v1 AES-GCM field envelope.
func (c *ClusterBootstrapCipher) EncryptField(field string, plaintext []byte) (string, error) {
	if c == nil || !validClusterBootstrapField(field) {
		return "", errors.New("cluster bootstrap field is invalid")
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", errors.New("cluster bootstrap encryption is unavailable")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || aead.NonceSize() != 12 {
		return "", errors.New("cluster bootstrap encryption is unavailable")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("cluster bootstrap encryption is unavailable")
	}
	sealed := aead.Seal(nil, nonce, plaintext, c.associatedData(field))
	envelope := make([]byte, 1+len(nonce)+len(sealed))
	envelope[0] = clusterBootstrapVersion
	copy(envelope[1:], nonce)
	copy(envelope[1+len(nonce):], sealed)
	return base64.StdEncoding.EncodeToString(envelope), nil
}

// DecryptField authenticates the v1 envelope and its cluster, host, and field binding.
func (c *ClusterBootstrapCipher) DecryptField(field, encoded string) ([]byte, error) {
	if c == nil || !validClusterBootstrapField(field) {
		return nil, errors.New("cluster bootstrap field is invalid")
	}
	envelope, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(envelope) < 1+12+16 || envelope[0] != clusterBootstrapVersion {
		return nil, errors.New("cluster bootstrap payload is invalid")
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, errors.New("cluster bootstrap decryption is unavailable")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || aead.NonceSize() != 12 {
		return nil, errors.New("cluster bootstrap decryption is unavailable")
	}
	nonce := envelope[1 : 1+aead.NonceSize()]
	plaintext, err := aead.Open(nil, nonce, envelope[1+aead.NonceSize():], c.associatedData(field))
	if err != nil {
		return nil, errors.New("cluster bootstrap payload authentication failed")
	}
	return plaintext, nil
}

func (c *ClusterBootstrapCipher) associatedData(field string) []byte {
	return []byte("cluster_join_v1|" + c.cluster + "|" + c.hostname + "|" + field)
}

func validClusterBootstrapContext(clusterID, hostname string) bool {
	if clusterID == "" || len(clusterID) > 128 || strings.Contains(clusterID, "|") {
		return false
	}
	for _, char := range []byte(clusterID) {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	normalized, err := NormalizeClusterHostname(hostname)
	return err == nil && normalized != ""
}

func validClusterBootstrapField(field string) bool {
	_, ok := clusterBootstrapFields[field]
	return ok
}

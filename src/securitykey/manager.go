package securitykey

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/argon2"
	"gorm.io/gorm"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

const privateFile = "pgp.priv.asc.enc"

var ErrKeypairExists = errors.New("security key already exists")
var ErrIdentityMismatch = errors.New("security key identity differs from this project")

var lifecycleLock sync.Mutex
var keyserverLock sync.Mutex

type Manager struct {
	DB                 *gorm.DB
	ConfigDir          string
	Identity           string
	InstallationSecret []byte
	Keyservers         []string
}

// NewManager resolves the project identity and canonical installation secret.
func NewManager(cfg *config.Config, db *gorm.DB) (*Manager, error) {
	if cfg == nil || db == nil {
		return nil, errors.New("security key service is not configured")
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(cfg.Application.Name)
	if name == "" {
		name = config.InternalName
	}
	identity := name + " Security"
	if contact := strings.TrimSpace(cfg.Contact.Security.Email); contact != "" {
		identity += " <" + contact + ">"
	}
	return &Manager{DB: db, ConfigDir: cfg.ConfigDir, Identity: identity, InstallationSecret: secret, Keyservers: append([]string(nil), cfg.Web.Security.Keyservers...)}, nil
}

type encryptedPrivate struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Memory     uint32 `json:"memory_kib"`
	Iterations uint32 `json:"iterations"`
	Lanes      uint8  `json:"lanes"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func (m *Manager) securityDir() string { return filepath.Join(m.ConfigDir, "security") }
func (m *Manager) publicPath() string  { return filepath.Join(m.securityDir(), "pgp.pub.asc") }
func (m *Manager) privatePath() string { return filepath.Join(m.securityDir(), privateFile) }

func (m *Manager) Generate(now time.Time) (model.SecurityKeypair, error) {
	lifecycleLock.Lock()
	defer lifecycleLock.Unlock()
	if m.DB == nil || len(m.InstallationSecret) != 32 || strings.TrimSpace(m.Identity) == "" {
		return model.SecurityKeypair{}, errors.New("security key service is not configured")
	}
	var existing int64
	if err := m.DB.Model(&model.SecurityKeypair{}).Where("revoked = ?", false).Count(&existing).Error; err != nil {
		return model.SecurityKeypair{}, err
	}
	if existing != 0 {
		return model.SecurityKeypair{}, ErrKeypairExists
	}
	identity := strings.TrimSpace(m.Identity)
	parts := strings.SplitN(identity, "<", 2)
	name, email := strings.TrimSpace(identity), ""
	if len(parts) == 2 {
		name, email = strings.TrimSpace(parts[0]), strings.TrimSuffix(strings.TrimSpace(parts[1]), ">")
	}
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, Time: func() time.Time { return now.UTC() }, KeyLifetimeSecs: uint32((2 * 365 * 24 * time.Hour) / time.Second)}
	entity, err := openpgp.NewEntity(name, "", email, cfg)
	if err != nil {
		return model.SecurityKeypair{}, err
	}
	priv, err := armorEntity(entity, true, cfg)
	if err != nil {
		return model.SecurityKeypair{}, err
	}
	pub, err := armorEntity(entity, false, cfg)
	if err != nil {
		return model.SecurityKeypair{}, err
	}
	if err := m.install(priv, pub); err != nil {
		return model.SecurityKeypair{}, err
	}
	meta := model.SecurityKeypair{Fingerprint: hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]), CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(2 * 365 * 24 * time.Hour)}
	if err := m.DB.Create(&meta).Error; err != nil {
		_ = os.Remove(m.privatePath())
		_ = os.Remove(m.publicPath())
		return model.SecurityKeypair{}, err
	}
	if err := m.Publish(now.UTC()); err != nil {
		logrus.WithError(err).Error("Publish generated security public key")
	}
	return meta, nil
}

// Rotate replaces the active key only after every retained PGP report has been
// re-encrypted and the new metadata commit marker is stored.
func (m *Manager) Rotate(now time.Time) error {
	lifecycleLock.Lock()
	defer lifecycleLock.Unlock()
	oldPrivate, err := m.ExportPrivate()
	if err != nil {
		return err
	}
	oldEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(oldPrivate))
	if err != nil || len(oldEntities) != 1 {
		return errors.New("active private key is invalid")
	}
	identity := strings.TrimSpace(m.Identity)
	parts := strings.SplitN(identity, "<", 2)
	name, email := identity, ""
	if len(parts) == 2 {
		name, email = strings.TrimSpace(parts[0]), strings.TrimSuffix(strings.TrimSpace(parts[1]), ">")
	}
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, Time: func() time.Time { return now.UTC() }, KeyLifetimeSecs: uint32((2 * 365 * 24 * time.Hour) / time.Second)}
	newEntity, err := openpgp.NewEntity(name, "", email, cfg)
	if err != nil {
		return err
	}
	newPrivate, err := armorEntity(newEntity, true, cfg)
	if err != nil {
		return err
	}
	newPublic, err := armorEntity(newEntity, false, cfg)
	if err != nil {
		return err
	}
	signature, err := signRotation(oldEntities[0], newPublic, cfg)
	if err != nil {
		return err
	}
	newEncrypted, err := m.encryptPrivate(newPrivate)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.securityDir(), 0700); err != nil {
		return err
	}
	pubStage, privStage := m.publicPath()+".new", m.privatePath()+".new"
	signaturePath := filepath.Join(m.securityDir(), "pgp.pub.asc.sig")
	signatureStage := signaturePath + ".new"
	if err := writeAtomic(pubStage, newPublic, 0644); err != nil {
		return err
	}
	if err := writeAtomic(privStage, newEncrypted, 0600); err != nil {
		_ = os.Remove(pubStage)
		return err
	}
	if err := writeAtomic(signatureStage, signature, 0644); err != nil {
		_ = os.Remove(pubStage)
		_ = os.Remove(privStage)
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(pubStage)
			_ = os.Remove(privStage)
			_ = os.Remove(signatureStage)
		}
	}()
	fingerprint := hex.EncodeToString(newEntity.PrimaryKey.Fingerprint[:])
	created := now.UTC()
	meta := model.SecurityKeypair{Fingerprint: fingerprint, CreatedAt: created, ExpiresAt: created.Add(2 * 365 * 24 * time.Hour), LastRotatedAt: &created}
	err = m.DB.Transaction(func(tx *gorm.DB) error {
		var reports []model.SecurityReport
		if err := tx.Where("body_alg = ?", "pgp").Find(&reports).Error; err != nil {
			return err
		}
		for _, report := range reports {
			message, err := openpgp.ReadMessage(bytes.NewReader(report.BodyEnc), oldEntities, func(keys []openpgp.Key, symmetric bool) ([]byte, error) {
				return nil, errors.New("security key is unexpectedly encrypted")
			}, cfg)
			if err != nil {
				return err
			}
			plain, err := io.ReadAll(message.UnverifiedBody)
			if err != nil {
				return err
			}
			var encrypted bytes.Buffer
			writer, err := openpgp.Encrypt(&encrypted, []*openpgp.Entity{newEntity}, nil, nil, cfg)
			if err != nil {
				return err
			}
			if _, err := writer.Write(plain); err != nil {
				_ = writer.Close()
				return err
			}
			if err := writer.Close(); err != nil {
				return err
			}
			if err := tx.Model(&model.SecurityReport{}).Where("tracking_id = ?", report.TrackingID).Update("body_enc", encrypted.Bytes()).Error; err != nil {
				return err
			}
		}
		if err := tx.Model(&model.SecurityKeypair{}).Where("revoked = ?", false).Update("revoked", true).Error; err != nil {
			return err
		}
		return tx.Create(&meta).Error
	})
	if err != nil {
		return err
	}
	committed = true
	oldPath := filepath.Join(m.securityDir(), "pgp.priv.old.asc.enc")
	if _, err := os.Stat(m.privatePath()); err == nil {
		if err := os.Rename(m.privatePath(), oldPath); err != nil {
			return err
		}
	}
	if err := os.Rename(privStage, m.privatePath()); err != nil {
		return err
	}
	if err := os.Rename(pubStage, m.publicPath()); err != nil {
		return err
	}
	if err := os.Rename(signatureStage, signaturePath); err != nil {
		return err
	}
	if err := m.Publish(now.UTC()); err != nil {
		logrus.WithError(err).Error("Publish rotated security public key")
	}
	return nil
}

func armorEntity(entity *openpgp.Entity, private bool, cfg *packet.Config) ([]byte, error) {
	var out bytes.Buffer
	kind := openpgp.PublicKeyType
	if private {
		kind = openpgp.PrivateKeyType
	}
	w, err := armor.Encode(&out, kind, nil)
	if err != nil {
		return nil, err
	}
	if private {
		err = entity.SerializePrivate(w, cfg)
	} else {
		err = entity.Serialize(w)
	}
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func signRotation(previous *openpgp.Entity, nextPublic []byte, cfg *packet.Config) ([]byte, error) {
	var signature bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&signature, previous, bytes.NewReader(nextPublic), cfg); err != nil {
		return nil, err
	}
	return signature.Bytes(), nil
}

func (m *Manager) install(priv, pub []byte) error {
	if err := os.MkdirAll(m.securityDir(), 0700); err != nil {
		return err
	}
	enc, err := m.encryptPrivate(priv)
	if err != nil {
		return err
	}
	if err := writeAtomic(m.privatePath(), enc, 0600); err != nil {
		return err
	}
	if err := writeAtomic(m.publicPath(), pub, 0644); err != nil {
		_ = os.Remove(m.privatePath())
		return err
	}
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pgp-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() { _ = os.Remove(name) }()
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (m *Manager) encryptPrivate(plaintext []byte) ([]byte, error) {
	const memory, iterations, lanes = uint32(64 * 1024), uint32(3), uint8(4)
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key := argon2.IDKey(m.InstallationSecret, salt, iterations, memory, lanes, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	data := encryptedPrivate{Version: 1, KDF: "argon2id-v1.3", Memory: memory, Iterations: iterations, Lanes: lanes, Salt: base64.StdEncoding.EncodeToString(salt), Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plaintext, []byte("casreg-pgp-private-v1")))}
	return json.Marshal(data)
}

func (m *Manager) decryptPrivate(data []byte) ([]byte, error) {
	var enc encryptedPrivate
	if err := json.Unmarshal(data, &enc); err != nil {
		return nil, err
	}
	if enc.Version != 1 || enc.KDF != "argon2id-v1.3" || enc.Memory != 64*1024 || enc.Iterations != 3 || enc.Lanes != 4 {
		return nil, errors.New("unsupported private-key encryption profile")
	}
	salt, err := base64.StdEncoding.DecodeString(enc.Salt)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("invalid private-key salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(enc.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(enc.Ciphertext)
	if err != nil {
		return nil, err
	}
	key := argon2.IDKey(m.InstallationSecret, salt, enc.Iterations, enc.Memory, enc.Lanes, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, []byte("casreg-pgp-private-v1"))
}

func (m *Manager) Public() ([]byte, error) { return os.ReadFile(m.publicPath()) }

func (m *Manager) RotationSignature() ([]byte, error) {
	return os.ReadFile(filepath.Join(m.securityDir(), "pgp.pub.asc.sig"))
}

// Encrypt protects report content with the active project public key.
func (m *Manager) Encrypt(plaintext []byte) ([]byte, error) {
	public, err := m.Public()
	if err != nil {
		return nil, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(public))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("active security public key is invalid")
	}
	var ciphertext bytes.Buffer
	writer, err := openpgp.Encrypt(&ciphertext, entities, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return ciphertext.Bytes(), nil
}

// Decrypt opens report content with the active project private key.
func (m *Manager) Decrypt(ciphertext []byte) ([]byte, error) {
	private, err := m.ExportPrivate()
	if err != nil {
		return nil, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("active security private key is invalid")
	}
	message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), entities, nil, nil)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(message.UnverifiedBody)
}

type keyserverRecord struct {
	Fingerprint string     `json:"fingerprint"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	Attempts    int        `json:"attempts"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	Final       bool       `json:"final"`
}

type PublicationStatus struct {
	Keyserver string
	State     string
	Detail    string
}

func (m *Manager) PublicationStatuses() ([]PublicationStatus, error) {
	data, err := os.ReadFile(filepath.Join(m.securityDir(), "keyservers.state"))
	if errors.Is(err, os.ErrNotExist) {
		return []PublicationStatus{}, nil
	}
	if err != nil {
		return nil, err
	}
	var state map[string]keyserverRecord
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, errors.New("keyserver state is invalid")
	}
	fingerprint, err := m.Fingerprint()
	if err != nil {
		return nil, err
	}
	statuses := make([]PublicationStatus, 0, len(m.Keyservers))
	for _, host := range m.Keyservers {
		host = strings.TrimSpace(strings.ToLower(host))
		record := state[fingerprint+":"+host]
		status := PublicationStatus{Keyserver: host, State: "pending"}
		switch {
		case record.PublishedAt != nil:
			status.State, status.Detail = "published", record.PublishedAt.UTC().Format(time.RFC3339)
		case record.Final || record.Attempts >= 8:
			status.State, status.Detail = "failed", ""
		case record.NextAttempt != nil:
			status.State, status.Detail = "retry", record.NextAttempt.UTC().Format(time.RFC3339)
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}

func (m *Manager) Publish(now time.Time) error {
	keyserverLock.Lock()
	defer keyserverLock.Unlock()
	pub, err := m.Public()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
	if err != nil || len(entities) != 1 {
		return errors.New("active public key is invalid")
	}
	fingerprint := hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:])
	statePath := filepath.Join(m.securityDir(), "keyservers.state")
	state := map[string]keyserverRecord{}
	if data, readErr := os.ReadFile(statePath); readErr == nil {
		if json.Unmarshal(data, &state) != nil {
			return errors.New("keyserver state is invalid")
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	for _, host := range m.Keyservers {
		host = strings.TrimSpace(strings.ToLower(host))
		if host == "" {
			continue
		}
		key := fingerprint + ":" + host
		record := state[key]
		if record.PublishedAt != nil || record.Final || record.Attempts >= 8 || record.NextAttempt != nil && now.Before(*record.NextAttempt) {
			continue
		}
		status, attemptErr := publishKey(host, pub)
		if attemptErr == nil && status == http.StatusOK {
			published := now.UTC()
			record = keyserverRecord{Fingerprint: fingerprint, PublishedAt: &published}
			logrus.WithFields(logrus.Fields{"event": "security.keyserver_published", "keyserver": host}).Info("Published security public key")
		} else {
			record.Fingerprint = fingerprint
			record.Attempts++
			if attemptErr == nil && status < 500 && status != http.StatusTooManyRequests {
				record.Final = true
				logrus.WithFields(logrus.Fields{"event": "security.keyserver_publish_failed", "keyserver": host, "status": status, "attempt": record.Attempts, "final": true}).Warn("Keyserver rejected the security public key")
			} else if record.Attempts < 8 {
				wait := time.Minute * time.Duration(1<<(record.Attempts-1))
				if wait > 6*time.Hour {
					wait = 6 * time.Hour
				}
				next := now.UTC().Add(wait)
				record.NextAttempt = &next
				fields := logrus.Fields{"event": "security.keyserver_publish_failed", "keyserver": host, "attempt": record.Attempts, "retry_at": next.Format(time.RFC3339), "final": false}
				if attemptErr != nil {
					logrus.WithFields(fields).WithError(attemptErr).Warn("Keyserver publication failed; retry scheduled")
				} else {
					fields["status"] = status
					logrus.WithFields(fields).Warn("Keyserver publication failed; retry scheduled")
				}
			} else {
				fields := logrus.Fields{"event": "security.keyserver_publish_failed", "keyserver": host, "attempt": record.Attempts, "final": true}
				if attemptErr != nil {
					logrus.WithFields(fields).WithError(attemptErr).Error("Keyserver publication exhausted retries")
				} else {
					fields["status"] = status
					logrus.WithFields(fields).Error("Keyserver publication exhausted retries")
				}
			}
		}
		state[key] = record
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(statePath, append(data, '\n'), 0600); err != nil {
		return err
	}
	var published []map[string]string
	for key, record := range state {
		if record.Fingerprint != fingerprint || record.PublishedAt == nil {
			continue
		}
		published = append(published, map[string]string{"keyserver": strings.TrimPrefix(key, fingerprint+":"), "published_at": record.PublishedAt.UTC().Format(time.RFC3339)})
	}
	publishedJSON, err := json.Marshal(published)
	if err != nil {
		return err
	}
	return m.DB.Model(&model.SecurityKeypair{}).Where("fingerprint = ?", fingerprint).Update("keyservers_published", string(publishedJSON)).Error
}

// RetryKeyservers retries keyserver submissions whose durable backoff has elapsed.
func (m *Manager) RetryKeyservers(now time.Time) error { return m.Publish(now) }

// CleanupRetired removes the encrypted previous key once its 30-day overlap ends.
func (m *Manager) CleanupRetired(now time.Time) error {
	var active model.SecurityKeypair
	if err := m.DB.Where("revoked = ?", false).Order("created_at DESC").First(&active).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	if active.LastRotatedAt == nil || now.Before(active.LastRotatedAt.Add(30*24*time.Hour)) {
		return nil
	}
	err := os.Remove(filepath.Join(m.securityDir(), "pgp.priv.old.asc.enc"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Recover completes or discards staged key files using the database fingerprint
// as the rotation transaction's commit marker.
func (m *Manager) Recover() error {
	lifecycleLock.Lock()
	defer lifecycleLock.Unlock()
	pubStage, privStage := m.publicPath()+".new", m.privatePath()+".new"
	signatureStage := filepath.Join(m.securityDir(), "pgp.pub.asc.sig.new")
	signaturePath := filepath.Join(m.securityDir(), "pgp.pub.asc.sig")
	_, pubErr := os.Stat(pubStage)
	_, privErr := os.Stat(privStage)
	if errors.Is(pubErr, os.ErrNotExist) && errors.Is(privErr, os.ErrNotExist) {
		return nil
	}
	if errors.Is(pubErr, os.ErrNotExist) {
		if _, err := os.Stat(signatureStage); err == nil {
			if err := os.Rename(signatureStage, signaturePath); err != nil {
				return err
			}
		}
		if err := os.Remove(privStage); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if pubErr != nil {
		return pubErr
	}
	staged, err := os.ReadFile(pubStage)
	if err != nil {
		return err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(staged))
	if err != nil || len(entities) != 1 {
		return errors.New("staged security public key is invalid")
	}
	fingerprint := hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:])
	var metadata model.SecurityKeypair
	if err := m.DB.Where("revoked = ?", false).Order("created_at DESC").First(&metadata).Error; err != nil {
		return err
	}
	if metadata.Fingerprint != fingerprint {
		_ = os.Remove(pubStage)
		_ = os.Remove(privStage)
		_ = os.Remove(signatureStage)
		return nil
	}
	if privErr == nil {
		oldPath := filepath.Join(m.securityDir(), "pgp.priv.old.asc.enc")
		if _, err := os.Stat(m.privatePath()); err == nil {
			if err := os.Rename(m.privatePath(), oldPath); err != nil {
				return err
			}
		}
		if err := os.Rename(privStage, m.privatePath()); err != nil {
			return err
		}
	} else if privErr != nil && !errors.Is(privErr, os.ErrNotExist) {
		return privErr
	} else {
		private, err := m.ExportPrivate()
		if err != nil {
			return errors.New("committed key rotation has no usable private key")
		}
		privateEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private))
		if err != nil || len(privateEntities) != 1 || hex.EncodeToString(privateEntities[0].PrimaryKey.Fingerprint[:]) != fingerprint {
			return errors.New("committed key rotation private key does not match its marker")
		}
	}
	if err := os.Rename(pubStage, m.publicPath()); err != nil {
		return err
	}
	if _, err := os.Stat(signatureStage); err == nil {
		return os.Rename(signatureStage, signaturePath)
	}
	if _, err := os.Stat(signaturePath); err != nil {
		return errors.New("committed key rotation signature is missing")
	}
	return nil
}

func publishKey(host string, pub []byte) (int, error) {
	if strings.ContainsAny(host, "/:@?#") {
		return 0, errors.New("invalid keyserver host")
	}
	lookupContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolved, err := net.DefaultResolver.LookupNetIP(lookupContext, "ip", host)
	if err != nil || len(resolved) == 0 {
		return 0, errors.New("keyserver host could not be resolved")
	}
	for _, address := range resolved {
		if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() {
			return 0, errors.New("keyserver resolves to a non-public address")
		}
	}
	var endpoint, contentType, body string
	if host == "keys.openpgp.org" {
		endpoint = "https://keys.openpgp.org/vks/v1/upload"
		contentType = "application/json"
		payload, err := json.Marshal(map[string]string{"keytext": string(pub)})
		if err != nil {
			return 0, err
		}
		body = string(payload)
	} else {
		endpoint = "https://" + host + "/pks/add"
		contentType = "application/x-www-form-urlencoded"
		body = "keytext=" + url.QueryEscape(string(pub))
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", contentType)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return nil, splitErr
		}
		var lastErr error
		for _, ip := range resolved {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	if host == "keys.openpgp.org" {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil || result.Fingerprint == "" || result.Status == "" {
			return resp.StatusCode, errors.New("keyserver returned an invalid response")
		}
	}
	return resp.StatusCode, nil
}

func (m *Manager) ExportPrivate() ([]byte, error) {
	data, err := os.ReadFile(m.privatePath())
	if err != nil {
		return nil, err
	}
	return m.decryptPrivate(data)
}

func (m *Manager) ImportPrivate(armored []byte, allowIdentityMismatch bool, now time.Time) (model.SecurityKeypair, error) {
	lifecycleLock.Lock()
	defer lifecycleLock.Unlock()
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(entities) != 1 {
		return model.SecurityKeypair{}, errors.New("invalid private key")
	}
	entity := entities[0]
	if entity.PrivateKey == nil || entity.PrivateKey.Encrypted {
		return model.SecurityKeypair{}, errors.New("private key must be unencrypted before import")
	}
	identityMatch := false
	for _, identity := range entity.Identities {
		if identity.UserId.Id == m.Identity {
			identityMatch = true
		}
	}
	if !identityMatch && !allowIdentityMismatch {
		return model.SecurityKeypair{}, ErrIdentityMismatch
	}
	pub, err := armorEntity(entity, false, nil)
	if err != nil {
		return model.SecurityKeypair{}, err
	}
	if err := m.install(armored, pub); err != nil {
		return model.SecurityKeypair{}, err
	}
	created := entity.PrimaryKey.CreationTime
	meta := model.SecurityKeypair{Fingerprint: hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]), CreatedAt: created.UTC(), ExpiresAt: created.UTC().Add(2 * 365 * 24 * time.Hour)}
	if err := m.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&model.SecurityKeypair{}).Where("revoked = ?", false).Update("revoked", true).Error; err != nil {
			return err
		}
		return tx.Create(&meta).Error
	}); err != nil {
		return model.SecurityKeypair{}, err
	}
	_ = now
	return meta, nil
}

func (m *Manager) Delete() error {
	lifecycleLock.Lock()
	defer lifecycleLock.Unlock()
	for _, path := range []string{m.publicPath(), m.privatePath(), filepath.Join(m.securityDir(), "pgp.priv.old.asc.enc"), filepath.Join(m.securityDir(), "pgp.pub.asc.sig"), filepath.Join(m.securityDir(), "pgp.pub.asc.sig.new"), m.publicPath() + ".new", m.privatePath() + ".new"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return m.DB.Model(&model.SecurityKeypair{}).Where("revoked = ?", false).Updates(map[string]any{"revoked": true, "updated_at": time.Now().UTC()}).Error
}

func (m *Manager) Fingerprint() (string, error) {
	pub, err := m.Public()
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
	if err != nil || len(entities) != 1 {
		return "", errors.New("invalid active public key")
	}
	return hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:]), nil
}

func (m *Manager) VerifyPrivate() error {
	b, err := m.ExportPrivate()
	if err != nil {
		return err
	}
	_, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("stored private key is invalid: %w", err)
	}
	return nil
}

var _ io.Reader

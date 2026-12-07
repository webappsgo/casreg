package model

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	legacyTarTypeReg   = byte(0)
	backupArchiveMagic = "BKUP1"
	backupArgonMemory  = uint32(65536)
	backupArgonTime    = uint32(3)
	backupArgonThreads = uint32(4)
)

var ErrBackupArchive = errors.New("backup archive is invalid")

type BackupArchiveFile struct {
	Path  string
	Data  []byte
	Mode  int64
	Mtime time.Time
}

type BackupArchiveEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Mtime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

type BackupArchiveManifest struct {
	Version    string               `json:"version"`
	CreatedAt  time.Time            `json:"created_at"`
	CreatedBy  string               `json:"created_by"`
	AppVersion string               `json:"app_version"`
	Contents   []string             `json:"contents"`
	Encrypted  bool                 `json:"encrypted"`
	Encryption string               `json:"encryption_method,omitempty"`
	Type       string               `json:"type"`
	SnapshotAt time.Time            `json:"snapshot_at"`
	Files      []BackupArchiveEntry `json:"files"`
	SHA256     string               `json:"sha256"`
	BaseBackup string               `json:"base_backup,omitempty"`
	BaseSHA256 string               `json:"base_sha256,omitempty"`
	Deleted    []string             `json:"deleted,omitempty"`
}

type VerifiedBackupArchive struct {
	Manifest BackupArchiveManifest
	Files    map[string][]byte
}

type BackupArchiveLimits struct {
	MaxCompressed int64
	MaxExpanded   int64
	MaxFiles      int
	MaxPathLength int
}

func BuildBackupArchive(files []BackupArchiveFile, manifest BackupArchiveManifest, password string, now time.Time) ([]byte, BackupArchiveManifest, error) {
	if len(files) == 0 || (manifest.Type != "" && manifest.Type != "full" && manifest.Type != "incremental") {
		return nil, BackupArchiveManifest{}, ErrBackupArchive
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	manifest.Version = "1.0.0"
	manifest.CreatedAt = now
	manifest.SnapshotAt = now
	if manifest.Type == "" {
		manifest.Type = "full"
	}
	manifest.Encrypted = password != ""
	manifest.Encryption = ""
	if manifest.Encrypted {
		manifest.Encryption = "AES-256-GCM"
	}
	manifest.Files = make([]BackupArchiveEntry, 0, len(files))
	manifest.Contents = make([]string, 0, len(files))
	seen := make(map[string]bool, len(files))
	for _, file := range files {
		clean, ok := safeBackupPath(file.Path)
		if !ok || clean == "manifest.json" || seen[clean] {
			return nil, BackupArchiveManifest{}, ErrBackupArchive
		}
		seen[clean] = true
		digest := sha256.Sum256(file.Data)
		mtime := file.Mtime
		if mtime.IsZero() {
			mtime = now
		}
		manifest.Files = append(manifest.Files, BackupArchiveEntry{Path: clean, Size: int64(len(file.Data)), Mtime: mtime.UTC().Unix(), SHA256: hex.EncodeToString(digest[:])})
		manifest.Contents = append(manifest.Contents, clean)
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	sort.Strings(manifest.Contents)
	manifest.SHA256 = backupManifestChecksum(manifest.Files)
	manifestData, err := json.Marshal(manifest)
	if err != nil {
		return nil, BackupArchiveManifest{}, err
	}
	var compressed bytes.Buffer
	zipper := gzip.NewWriter(&compressed)
	archive := tar.NewWriter(zipper)
	for _, file := range files {
		clean, _ := safeBackupPath(file.Path)
		mode := file.Mode & 0o777
		if mode == 0 {
			mode = 0o600
		}
		mtime := file.Mtime
		if mtime.IsZero() {
			mtime = now
		}
		header := &tar.Header{Name: clean, Mode: mode, Size: int64(len(file.Data)), ModTime: mtime.UTC(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := archive.WriteHeader(header); err != nil {
			return nil, BackupArchiveManifest{}, err
		}
		if _, err := archive.Write(file.Data); err != nil {
			return nil, BackupArchiveManifest{}, err
		}
	}
	if err := archive.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(manifestData)), ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return nil, BackupArchiveManifest{}, err
	}
	if _, err := archive.Write(manifestData); err != nil {
		return nil, BackupArchiveManifest{}, err
	}
	if err := archive.Close(); err != nil {
		return nil, BackupArchiveManifest{}, err
	}
	if err := zipper.Close(); err != nil {
		return nil, BackupArchiveManifest{}, err
	}
	data := compressed.Bytes()
	if password != "" {
		data, err = encryptBackupArchive(data, password)
		if err != nil {
			return nil, BackupArchiveManifest{}, err
		}
	}
	return data, manifest, nil
}

func VerifyBackupArchive(data []byte, password string, limits BackupArchiveLimits) (VerifiedBackupArchive, error) {
	if limits.MaxCompressed > 0 && int64(len(data)) > limits.MaxCompressed {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: compressed size limit exceeded", ErrBackupArchive)
	}
	encrypted := bytes.HasPrefix(data, []byte(backupArchiveMagic))
	if encrypted {
		var err error
		data, err = decryptBackupArchive(data, password)
		if err != nil {
			return VerifiedBackupArchive{}, err
		}
	} else if password != "" {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: password supplied for an unencrypted archive", ErrBackupArchive)
	}
	zipper, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: invalid gzip stream", ErrBackupArchive)
	}
	defer func() { _ = zipper.Close() }()
	archive := tar.NewReader(zipper)
	files := make(map[string][]byte)
	var manifest BackupArchiveManifest
	var expanded int64
	for {
		header, nextErr := archive.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: invalid tar stream", ErrBackupArchive)
		}
		name, ok := safeBackupPath(header.Name)
		if !ok || len(header.Name) > limits.MaxPathLength && limits.MaxPathLength > 0 || header.Typeflag != tar.TypeReg && header.Typeflag != legacyTarTypeReg || header.Size < 0 {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: unsafe archive entry", ErrBackupArchive)
		}
		if _, exists := files[name]; exists || name == "manifest.json" && manifest.Version != "" {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: duplicate archive path", ErrBackupArchive)
		}
		if limits.MaxFiles > 0 && len(files)+1 > limits.MaxFiles {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: file-count limit exceeded", ErrBackupArchive)
		}
		expanded += header.Size
		if limits.MaxExpanded > 0 && expanded > limits.MaxExpanded {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: expanded-size limit exceeded", ErrBackupArchive)
		}
		if header.Size > int64(int(^uint(0)>>1)) {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: entry too large", ErrBackupArchive)
		}
		content, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
		if err != nil || int64(len(content)) != header.Size {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: truncated archive entry", ErrBackupArchive)
		}
		if name == "manifest.json" {
			if err := json.Unmarshal(content, &manifest); err != nil {
				return VerifiedBackupArchive{}, fmt.Errorf("%w: invalid manifest", ErrBackupArchive)
			}
			continue
		}
		files[name] = content
	}
	if manifest.Version != "1.0.0" || manifest.SHA256 == "" || manifest.SHA256 != backupManifestChecksum(manifest.Files) {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: manifest checksum mismatch", ErrBackupArchive)
	}
	if manifest.Type != "full" && manifest.Type != "incremental" {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: invalid backup type", ErrBackupArchive)
	}
	if manifest.Encrypted != encrypted {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: encryption metadata mismatch", ErrBackupArchive)
	}
	if len(files) != len(manifest.Files) {
		return VerifiedBackupArchive{}, fmt.Errorf("%w: manifest file count mismatch", ErrBackupArchive)
	}
	for _, entry := range manifest.Files {
		content, ok := files[entry.Path]
		if !ok || int64(len(content)) != entry.Size {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: manifest entry mismatch", ErrBackupArchive)
		}
		digest := sha256.Sum256(content)
		if hex.EncodeToString(digest[:]) != entry.SHA256 {
			return VerifiedBackupArchive{}, fmt.Errorf("%w: content checksum mismatch", ErrBackupArchive)
		}
	}
	return VerifiedBackupArchive{Manifest: manifest, Files: files}, nil
}

func safeBackupPath(value string) (string, bool) {
	if value == "" || strings.ContainsAny(value, "\\\x00") || strings.HasPrefix(value, "/") || path.IsAbs(value) {
		return "", false
	}
	clean := path.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func backupManifestChecksum(entries []BackupArchiveEntry) string {
	ordered := append([]BackupArchiveEntry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	hash := sha256.New()
	for _, entry := range ordered {
		_, _ = fmt.Fprintf(hash, "%s  %s\n", entry.SHA256, entry.Path)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func encryptBackupArchive(plain []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, ErrBackupArchive
	}
	var salt [16]byte
	var nonce [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), salt[:], backupArgonTime, backupArgonMemory, uint8(backupArgonThreads), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := hex.EncodeToString(mac.Sum(nil))[:8]
	header := make([]byte, 55)
	copy(header[:5], backupArchiveMagic)
	copy(header[5:21], salt[:])
	binary.BigEndian.PutUint32(header[21:25], backupArgonMemory)
	binary.BigEndian.PutUint32(header[25:29], backupArgonTime)
	binary.BigEndian.PutUint32(header[29:33], backupArgonThreads)
	copy(header[33:45], nonce[:])
	copy(header[45:53], keyID)
	binary.BigEndian.PutUint16(header[53:55], 0)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return append(header, gcm.Seal(nil, nonce[:], plain, header)...), nil
}

func decryptBackupArchive(data []byte, password string) ([]byte, error) {
	if len(data) < 55 || password == "" || string(data[:5]) != backupArchiveMagic {
		return nil, ErrBackupArchive
	}
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > 255 || len(data) < 55+baseLen+16 {
		return nil, ErrBackupArchive
	}
	if baseLen != 0 {
		return nil, fmt.Errorf("%w: incremental encryption header unsupported", ErrBackupArchive)
	}
	memory := binary.BigEndian.Uint32(data[21:25])
	iterations := binary.BigEndian.Uint32(data[25:29])
	threads := binary.BigEndian.Uint32(data[29:33])
	if memory < 8192 || memory > 1048576 || iterations < 1 || iterations > 10 || threads < 1 || threads > 16 || memory < 8*threads {
		return nil, ErrBackupArchive
	}
	key := argon2.IDKey([]byte(password), data[5:21], iterations, memory, uint8(threads), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))[:8]), data[45:53]) {
		return nil, fmt.Errorf("%w: password_mismatch", ErrBackupArchive)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	headerLen := 55 + baseLen
	return gcm.Open(nil, data[33:45], data[headerLen:], data[:headerLen])
}

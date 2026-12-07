package model

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"
)

var auditFileWriter struct {
	sync.RWMutex
	write func(*AuditLog) error
}

const auditCrockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// SetAuditFileWriter installs the authoritative append-only audit sink.
func SetAuditFileWriter(write func(*AuditLog) error) {
	auditFileWriter.Lock()
	auditFileWriter.write = write
	auditFileWriter.Unlock()
}

func currentAuditFileWriter() func(*AuditLog) error {
	auditFileWriter.RLock()
	defer auditFileWriter.RUnlock()
	return auditFileWriter.write
}

func newAuditID(at time.Time) (string, error) {
	// ULIDs use 48 timestamp bits followed by 80 cryptographically random bits.
	millis := at.UTC().UnixMilli()
	if millis < 0 || millis >= 1<<48 {
		return "", errors.New("audit timestamp exceeds ULID range")
	}
	randomBytes := make([]byte, 10)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", err
	}
	random := new(big.Int).SetBytes(randomBytes)
	value := new(big.Int).SetInt64(millis)
	value.Lsh(value, 80).Or(value, random)
	encoded := strings.Repeat("0", 26)
	chars := []byte(encoded)
	base := big.NewInt(32)
	remainder := new(big.Int)
	for index := len(chars) - 1; index >= 0; index-- {
		value.QuoRem(value, base, remainder)
		chars[index] = auditCrockford[remainder.Int64()]
	}
	if value.Sign() != 0 {
		return "", errors.New("audit timestamp exceeds ULID range")
	}
	return string(chars), nil
}

// NewAuditID returns a time-ordered identifier suitable for an audit record.
func NewAuditID(at time.Time) (string, error) {
	return newAuditID(at)
}

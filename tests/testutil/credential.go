package testutil

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func Credential(t testing.TB, prefix string) string {
	t.Helper()
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatalf("generate test credential: %v", err)
	}
	return prefix + hex.EncodeToString(value)
}

package model

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestClusterBootstrapCipherRoundTripAndBindings(t *testing.T) {
	token := "node_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cipher, err := NewClusterBootstrapCipher(token, "cluster_123", "Node2.Example.com")
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"password":"fake-test-value"}`)
	encoded, err := cipher.EncryptField("database.password_encrypted", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cipher.DecryptField("database.password_encrypted", encoded)
	if err != nil || !bytes.Equal(decoded, plaintext) {
		t.Fatalf("round trip failed: decoded=%q error=%v", decoded, err)
	}

	otherCluster, err := NewClusterBootstrapCipher(token, "cluster_456", "node2.example.com")
	if err != nil {
		t.Fatal(err)
	}
	otherHost, err := NewClusterBootstrapCipher(token, "cluster_123", "node3.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() error{
		"field":    func() error { _, err := cipher.DecryptField("cache.password_encrypted", encoded); return err },
		"cluster":  func() error { _, err := otherCluster.DecryptField("database.password_encrypted", encoded); return err },
		"hostname": func() error { _, err := otherHost.DecryptField("database.password_encrypted", encoded); return err },
	} {
		if err := check(); err == nil {
			t.Errorf("payload authenticated with a different %s", name)
		}
	}
}

func TestClusterBootstrapCipherRejectsInvalidEnvelope(t *testing.T) {
	cipher, err := NewClusterBootstrapCipher("node_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "cluster_123", "node2.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range []string{"!", base64.StdEncoding.EncodeToString([]byte{1, 2}), base64.StdEncoding.EncodeToString([]byte{2, 0, 0, 0})} {
		if _, err := cipher.DecryptField("secrets.encrypted", encoded); err == nil {
			t.Errorf("accepted invalid envelope %q", encoded)
		}
	}
	if _, err := cipher.EncryptField("unlisted.secret", []byte("value")); err == nil {
		t.Fatal("accepted an unlisted encrypted field")
	}
	if _, err := NewClusterBootstrapCipher("invalid", "cluster_123", "node2.example.com"); err == nil {
		t.Fatal("accepted an invalid join token")
	}
	if _, err := NewClusterBootstrapCipher(strings.Repeat("k", 64), "cluster_123", "node2.example.com"); err != nil {
		t.Fatalf("accepted cluster API key credential: %v", err)
	}
}

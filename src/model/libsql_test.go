package model

import (
	"strings"
	"testing"
)

func TestOpenLibSQLUsesSeparateTokenAndRemoteConnector(t *testing.T) {
	database, err := openLibSQL("libsql://db.example.com", "secret-token")
	if err != nil {
		t.Fatalf("create remote libSQL handle: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close remote libSQL handle: %v", err)
	}
}

func TestOpenLibSQLRejectsURLCredentialsAndQueriesWithoutLeakingThem(t *testing.T) {
	for _, databaseURL := range []string{
		"https://user:password@db.example.com",
		"https://db.example.com?authToken=secret-token",
		"https://db.example.com?tls=false",
		"https://db.example.com?unknown=secret-token",
	} {
		if database, err := openLibSQL(databaseURL, ""); err == nil {
			_ = database.Close()
			t.Fatalf("accepted invalid libSQL URL %q", databaseURL)
		} else if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "password") {
			t.Fatalf("connector error exposed URL credentials: %v", err)
		}
	}
}

func TestOpenLibSQLAllowsOnlyPrivatePlainHTTP(t *testing.T) {
	database, err := openLibSQL("http://127.0.0.1:8080", "local-token")
	if err != nil {
		t.Fatalf("private local sqld URL was rejected: %v", err)
	}
	_ = database.Close()
	if _, err := openLibSQL("http://8.8.8.8:8080", "secret-token"); err == nil {
		t.Fatal("accepted unencrypted public-host URL")
	}
}

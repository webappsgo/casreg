package model

import "testing"

func TestPublicNameValidationAndNormalization(t *testing.T) {
	valid := []string{"casreg", "two-words", "a9", "Ｍｙ-Ａｐｐ"}
	for _, value := range valid {
		if !ValidPublicName(value) {
			t.Errorf("ValidPublicName(%q) = false", value)
		}
	}
	if got := NormalizePublicName("  Ｍｙ-Ａｐｐ  "); got != "my-app" {
		t.Errorf("NormalizePublicName() = %q, want my-app", got)
	}
	invalid := []string{"a", "A", "two--words", "admin", "admin2", "root7", "users", "favicon.ico", "name.svg", "-leading", "trailing-", "_private", ".hidden", "name_with_underscore", "a-very-long-public-name-that-is-over-thirty-nine-characters", "library", "alpine", "ubuntu", "google"}
	for _, value := range invalid {
		if ValidPublicName(value) {
			t.Errorf("ValidPublicName(%q) = true", value)
		}
	}
}

func TestReservedPublicNameUnicodeAndAtPrefix(t *testing.T) {
	for _, value := range []string{"ＡＤＭＩＮ", "@admin", "@root2"} {
		if !IsReservedPublicName(value) {
			t.Errorf("IsReservedPublicName(%q) = false", value)
		}
	}
	if IsReservedPublicName("") {
		t.Fatal("empty name is invalid syntax, not a reserved name")
	}
}

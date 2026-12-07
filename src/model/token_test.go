package model

import (
	"regexp"
	"testing"
)

func TestGenerateTokenForRoleUsesScopedOpaqueFormat(t *testing.T) {
	pattern := regexp.MustCompile(`^(adm|usr)_[0-9A-Za-z]{32}$`)
	for _, role := range []struct {
		role   string
		prefix string
	}{
		{role: RoleAdmin, prefix: "adm_"},
		{role: RoleUser, prefix: "usr_"},
	} {
		token, err := GenerateTokenForRole(role.role)
		if err != nil {
			t.Fatal(err)
		}
		if !pattern.MatchString(token) || token[:4] != role.prefix {
			t.Fatalf("generated token %q does not match the required format", token)
		}
		if HashToken(token) == token {
			t.Fatal("token hash unexpectedly equals plaintext")
		}
	}
}

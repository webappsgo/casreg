package middleware

import (
	"crypto/subtle"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// OperatorToken protects debug-only routes with the server token in secrets.yml.
func OperatorToken(configDir string, render ErrorRenderer) func(http.Handler) http.Handler {
	if render == nil {
		render = renderRecoveryFallback
	}
	var once sync.Once
	var token string
	var loadErr error
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { token, loadErr = readOperatorToken(configDir) })
			if loadErr != nil {
				log.Print("debug operator token is unavailable")
				render(w, r, http.StatusServiceUnavailable)
				return
			}
			provided := bearerCredential(r.Header.Get("Authorization"))
			if len(provided) != len(token) || subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
				render(w, r, http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func readOperatorToken(configDir string) (string, error) {
	contents, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		return "", err
	}
	var secrets struct {
		Server struct {
			Token string `yaml:"token"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(contents, &secrets); err != nil {
		return "", err
	}
	token := strings.TrimSpace(secrets.Server.Token)
	if token == "" {
		return "", os.ErrNotExist
	}
	if !regexp.MustCompile(`^adm_[A-Za-z0-9]{32}$`).MatchString(token) {
		return "", os.ErrPermission
	}
	return token, nil
}

func bearerCredential(value string) string {
	parts := strings.Fields(value)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

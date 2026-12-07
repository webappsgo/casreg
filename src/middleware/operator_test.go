package middleware

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/casreg/tests/testutil"
)

func TestOperatorTokenRequiresHeaderCredential(t *testing.T) {
	configDir := t.TempDir()
	token := "adm_" + testutil.Credential(t, "")[:32]
	contents := []byte("server:\n  token: " + token + "\n")
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	var renderedStatus int
	endpoint := OperatorToken(configDir, func(w http.ResponseWriter, _ *http.Request, status int) {
		renderedStatus = status
		w.WriteHeader(status)
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, test := range []struct {
		name      string
		authorize string
		query     string
		want      int
	}{
		{name: "missing", want: http.StatusUnauthorized},
		{name: "wrong", authorize: "Bearer adm_" + testutil.Credential(t, "")[:32], want: http.StatusUnauthorized},
		{name: "query only", query: token, want: http.StatusUnauthorized},
		{name: "valid bearer", authorize: "bearer " + token, want: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/debug/error500", nil)
			if test.query != "" {
				request.URL.RawQuery = "token=" + test.query
			}
			if test.authorize != "" {
				request.Header.Set("Authorization", test.authorize)
			}
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d", response.Code, test.want)
			}
			if test.want == http.StatusUnauthorized && renderedStatus != http.StatusUnauthorized {
				t.Fatalf("renderer status = %d, want 401", renderedStatus)
			}
		})
	}
}

func TestOperatorTokenUnavailableUsesServiceError(t *testing.T) {
	var renderedStatus int
	endpoint := OperatorToken(t.TempDir(), func(w http.ResponseWriter, _ *http.Request, status int) {
		renderedStatus = status
		w.WriteHeader(status)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("next handler ran without a server token") }))
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/error500", nil))
	if response.Code != http.StatusServiceUnavailable || renderedStatus != http.StatusServiceUnavailable {
		t.Fatalf("unavailable response = %d, renderer status = %d", response.Code, renderedStatus)
	}
}

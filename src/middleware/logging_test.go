package middleware

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

type hijackTestResponseWriter struct {
	*httptest.ResponseRecorder
	called bool
}

func (w *hijackTestResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.called = true
	server, client := net.Pipe()
	_ = client.Close()
	return server, bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server)), nil
}

func TestLoggingPreservesHijackerCapability(t *testing.T) {
	underlying := &hijackTestResponseWriter{ResponseRecorder: httptest.NewRecorder()}
	handler := Logging(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("logging response writer does not expose http.Hijacker")
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Fatalf("hijack response: %v", err)
		}
		_ = conn.Close()
	}))
	handler.ServeHTTP(underlying, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if !underlying.called {
		t.Fatal("logging response writer did not forward Hijack")
	}
}

func TestLoggingSuppressesOnlySuccessfulHealthChecks(t *testing.T) {
	logger := logrus.StandardLogger()
	originalOutput := logger.Out
	originalLevel := logger.GetLevel()
	originalFormatter := logger.Formatter
	logger.SetLevel(logrus.InfoLevel)
	logger.SetFormatter(&logrus.TextFormatter{DisableColors: true})
	t.Cleanup(func() {
		logger.SetOutput(originalOutput)
		logger.SetLevel(originalLevel)
		logger.SetFormatter(originalFormatter)
	})

	for _, test := range []struct {
		name       string
		method     string
		path       string
		status     int
		wantLogged bool
	}{
		{name: "frontend health", method: http.MethodGet, path: "/server/healthz", status: http.StatusOK},
		{name: "API health", method: http.MethodGet, path: "/api/v1/server/healthz", status: http.StatusOK},
		{name: "root health alias", method: http.MethodGet, path: "/healthz", status: http.StatusOK},
		{name: "failed health", method: http.MethodGet, path: "/api/healthz", status: http.StatusServiceUnavailable, wantLogged: true},
		{name: "other request", method: http.MethodGet, path: "/api/v1/users/me", status: http.StatusOK, wantLogged: true},
		{name: "health mutation", method: http.MethodPost, path: "/server/healthz", status: http.StatusOK, wantLogged: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			logger.SetOutput(&output)
			handler := Logging(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
			}))
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(test.method, test.path, nil))
			if logged := output.Len() > 0; logged != test.wantLogged {
				t.Fatalf("logged = %t, want %t; output = %q", logged, test.wantLogged, output.String())
			}
			if test.wantLogged && !strings.Contains(output.String(), "HTTP request") && test.status < 500 {
				t.Fatalf("request log missing: %q", output.String())
			}
		})
	}
}

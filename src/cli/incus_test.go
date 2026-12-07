package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseIncusReference(t *testing.T) {
	for input, want := range map[string]string{
		"casreg:oracle/7/default": "oracle/7/default",
		"incus:oracle/7/default":  "oracle/7/default",
		"sha256fingerprint":       "sha256fingerprint",
	} {
		got, err := parseIncusReference(input)
		if err != nil || got.name != want {
			t.Errorf("parseIncusReference(%q) = %#v, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", "casreg:", "casreg:a/../b", "incus:a//b", "incus:a?token=x"} {
		if _, err := parseIncusReference(input); err == nil {
			t.Errorf("parseIncusReference(%q) accepted an invalid reference", input)
		}
	}
}

func TestPushIncusImageUploadsFilesAndWaitsForOperation(t *testing.T) {
	directory := t.TempDir()
	metadataPath := filepath.Join(directory, "lxd.tar.xz")
	rootfsPath := filepath.Join(directory, "rootfs.squashfs")
	if err := os.WriteFile(metadataPath, []byte("metadata contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfsPath, []byte("rootfs contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	waits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("Accept-Language = %q, want fr", got)
		}
		switch r.URL.Path {
		case "/1.0/images":
			if r.Method != http.MethodPost || r.URL.Query().Get("alias") != "oracle/7/default" {
				t.Errorf("unexpected image upload request: %s %s", r.Method, r.URL.String())
			}
			if err := r.ParseMultipartForm(1024); err != nil {
				t.Errorf("parse upload form: %v", err)
				return
			}
			for field, expected := range map[string]string{"metadata": "metadata contents", "rootfs": "rootfs contents"} {
				file, _, err := r.FormFile(field)
				if err != nil {
					t.Errorf("missing %s upload: %v", field, err)
					continue
				}
				contents, readErr := io.ReadAll(file)
				_ = file.Close()
				if readErr != nil || string(contents) != expected {
					t.Errorf("%s contents = %q, read error = %v", field, contents, readErr)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"type":"async","status":"Operation created","status_code":100,"metadata":{"id":"op-1"}}`)
		case "/1.0/operations/op-1/wait":
			if r.URL.Query().Get("timeout") != "30" {
				t.Errorf("operation wait timeout = %q", r.URL.Query().Get("timeout"))
			}
			w.Header().Set("Content-Type", "application/json")
			waits++
			status := "Running"
			if waits > 1 {
				status = "Success"
			}
			_, _ = fmt.Fprintf(w, `{"type":"sync","status":"Success","status_code":200,"metadata":{"status":%q}}`, status)
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, err := validateServerURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := parseIncusReference("casreg:oracle/7/default")
	if err != nil {
		t.Fatal(err)
	}
	if err := pushIncusImage(metadataPath, rootfsPath, reference, base, "token", 2*time.Second, "fr"); err != nil {
		t.Fatalf("pushIncusImage failed: %v", err)
	}
	if waits < 2 {
		t.Fatalf("operation wait requests = %d, want polling until completion", waits)
	}
}

func TestCopyPrivateFileStreamsWithoutOverwriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootfs.squashfs")
	contents := strings.Repeat("image-data", 1024)
	if err := copyPrivateFile(path, strings.NewReader(contents)); err != nil {
		t.Fatalf("copyPrivateFile failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != contents {
		t.Fatalf("written data length = %d, error = %v", len(data), err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, error = %v", info.Mode().Perm(), err)
	}
	if err := copyPrivateFile(path, strings.NewReader("replacement")); err == nil {
		t.Fatal("copyPrivateFile overwrote an existing file")
	}
}

func TestIncusFingerprintResolvesAliasesAndRejectsMissingImages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/prefix/1.0/images" || r.URL.Query().Get("recursion") != "1" || r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("image-list request = %s %s", r.Method, r.URL.String())
		}
		_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200,"metadata":[{"fingerprint":"abc123","aliases":[{"name":"stable"}]}]}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL + "/prefix")
	fingerprint, err := incusFingerprint(context.Background(), server.Client(), base, incusReference{name: "stable"}, "token")
	if err != nil || fingerprint != "abc123" {
		t.Fatalf("alias fingerprint = %q, %v", fingerprint, err)
	}
	if _, err := incusFingerprint(context.Background(), server.Client(), base, incusReference{name: "missing"}, "token"); err == nil {
		t.Fatal("missing Incus image was accepted")
	}
}

func TestReadIncusEnvelopeRejectsMalformedAndErrorResponses(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "malformed JSON", status: http.StatusOK, body: "not-json"},
		{name: "HTTP error", status: http.StatusBadRequest, body: `{"type":"error","error":"bad request"}`},
		{name: "API error envelope", status: http.StatusOK, body: `{"type":"error","error":"operation failed"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body))}
			if _, err := readIncusEnvelope(response); err == nil {
				t.Fatal("invalid Incus envelope was accepted")
			}
		})
	}
}

func TestReadIncusEnvelopeDetectsRevokedToken(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Body:       io.NopCloser(strings.NewReader(`{"type":"error","error":"revoked","code":"TOKEN_REVOKED"}`)),
	}
	if _, err := readIncusEnvelope(response); err != errClientTokenRevoked {
		t.Fatalf("revoked Incus response error=%v", err)
	}
}

func TestPullIncusImageWritesOnlySupportedPrivateParts(t *testing.T) {
	var archive bytes.Buffer
	writer := multipart.NewWriter(&archive)
	for filename, contents := range map[string]string{
		"lxd.tar.xz":      "metadata-data",
		"rootfs.squashfs": "rootfs-data",
		"unexpected.txt":  "ignore-me",
	} {
		part, err := writer.CreateFormFile("files", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/1.0/images":
			_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200,"metadata":[{"fingerprint":"abc123","aliases":[{"name":"stable"}]}]}`)
		case "/1.0/images/abc123/export":
			w.Header().Set("Content-Type", writer.FormDataContentType())
			_, _ = w.Write(archive.Bytes())
		default:
			t.Errorf("unexpected Incus path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	destination := filepath.Join(t.TempDir(), "image")
	if err := pullIncusImage(destination, incusReference{name: "stable"}, base, "", time.Second); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"metadata": "metadata-data", "rootfs.squashfs": "rootfs-data"} {
		path := filepath.Join(destination, name)
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("pulled %s=%q err=%v", name, got, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("pulled file mode=%v err=%v", info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(destination, "unexpected.txt")); !os.IsNotExist(err) {
		t.Errorf("unsupported archive part was saved: %v", err)
	}
}

func TestWaitIncusOperationReportsFailuresAndHonorsContext(t *testing.T) {
	for _, test := range []struct {
		name, status, operationError string
		wantError                    string
	}{
		{name: "success", status: "Success"},
		{name: "failure", status: "Failure", operationError: "denied", wantError: "denied"},
		{name: "unknown", status: "mystery", wantError: "unknown status"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/1.0/operations/op-1/wait" {
					t.Errorf("operation path = %q", r.URL.Path)
				}
				body, _ := json.Marshal(map[string]any{"type": "sync", "status": "Success", "status_code": 200, "metadata": map[string]string{"status": test.status, "err": test.operationError}})
				_, _ = w.Write(body)
			}))
			defer server.Close()
			base, _ := url.Parse(server.URL)
			err := waitIncusOperation(context.Background(), server.Client(), base, "op-1", "")
			if test.wantError == "" && err != nil {
				t.Fatal(err)
			}
			if test.wantError != "" && (err == nil || !strings.Contains(err.Error(), test.wantError)) {
				t.Fatalf("operation error=%v, want %q", err, test.wantError)
			}
		})
	}
	if err := waitIncusOperation(context.Background(), http.DefaultClient, nil, "bad/id", ""); err == nil {
		t.Fatal("unsafe operation identifier was accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200,"metadata":{"status":"Running"}}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	if err := waitIncusOperation(ctx, server.Client(), base, "op-1", ""); err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("running operation context error=%v", err)
	}
}

func TestManageIncusImageDispatchesCopyTagAndRemove(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/1.0/images":
			_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200,"metadata":[{"fingerprint":"abc123","aliases":[{"name":"source"}]}]}`)
		case "/api/v2/images/copies":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["image_type"] != "incus" || body["destination"] != "target" {
				t.Errorf("copy request body=%v err=%v", body, err)
			}
			seen = append(seen, "copy")
			_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200}`)
		case "/1.0/images/abc123/aliases":
			seen = append(seen, "tag")
			_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200}`)
		case "/1.0/images/abc123":
			seen = append(seen, "rm")
			_, _ = fmt.Fprint(w, `{"type":"sync","status":"Success","status_code":200}`)
		default:
			t.Errorf("unexpected management request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	source := incusReference{name: "source"}
	destination := incusReference{name: "target"}
	for _, command := range []string{"copy", "tag", "rm"} {
		var target *incusReference
		if command != "rm" {
			target = &destination
		}
		if err := manageIncusImage(command, source, target, base, "", time.Second, "v2"); err != nil {
			t.Errorf("manage %s: %v", command, err)
		}
	}
	if strings.Join(seen, ",") != "copy,tag,rm" {
		t.Fatalf("management operations=%v", seen)
	}
	if err := manageIncusImage("copy", source, nil, base, "", time.Second, "v1"); err == nil {
		t.Fatal("copy without destination was accepted")
	}
}

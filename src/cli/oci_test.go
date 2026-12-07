package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseImageReferenceAndPaths(t *testing.T) {
	valid := []struct {
		value string
		tag   string
	}{
		{"registry.example.com/team/image", "latest"},
		{"registry.example.com/team/image:v2", "v2"},
		{"registry.example.com/team/sub/image:release-1", "release-1"},
	}
	for _, test := range valid {
		reference, err := parseImageReference(test.value)
		if err != nil {
			t.Fatalf("parseImageReference(%q): %v", test.value, err)
		}
		if reference.tag != test.tag || !strings.Contains(reference.manifestPath(), "/manifests/"+test.tag) {
			t.Fatalf("parsed reference=%+v path=%q", reference, reference.manifestPath())
		}
		if !strings.Contains(reference.blobPath("sha256:abc"), "/blobs/sha256:abc") {
			t.Fatalf("unexpected blob path %q", reference.blobPath("sha256:abc"))
		}
	}
	for _, value := range []string{"", "registry", "registry/", "registry/../escape", "registry/repo:", "registry/repo?query", "registry/repo@digest", "reg:istry/repo", "registry/a\\b"} {
		if _, err := parseImageReference(value); err == nil {
			t.Errorf("parseImageReference(%q) unexpectedly succeeded", value)
		}
	}
}

func TestHTTPImageRequestCarriesSelectedLanguage(t *testing.T) {
	target, err := url.Parse("https://registry.example.com/v2/library/alpine/manifests/latest")
	if err != nil {
		t.Fatal(err)
	}
	request, err := httpImageRequest(http.MethodGet, target, nil, 0, "", "casreg-cli/test", "de")
	if err != nil {
		t.Fatal(err)
	}
	if got := request.Header.Get("Accept-Language"); got != "de" {
		t.Fatalf("Accept-Language = %q, want de", got)
	}
}

func TestReadLayoutManifestAndRejectsInvalidDescriptors(t *testing.T) {
	root := t.TempDir()
	manifestBytes, manifest, blobs := createTestOCILayout(t, root)
	readBytes, readManifest, err := readLayoutManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	if string(readBytes) != string(manifestBytes) || readManifest.SchemaVersion != 2 || len(readManifest.Layers) != len(manifest.Layers) {
		t.Fatalf("read manifest=%+v bytes=%q", readManifest, readBytes)
	}
	for _, digest := range []string{"", "sha1:abcd", "sha256:xyz", "sha256:" + strings.Repeat("z", 64)} {
		if _, err := descriptorPath(root, descriptor{Digest: digest}); err == nil {
			t.Errorf("descriptorPath accepted %q", digest)
		}
	}
	if len(blobs) != 2 {
		t.Fatalf("test layout blobs=%d", len(blobs))
	}
	if err := os.WriteFile(filepath.Join(root, "oci-layout"), []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readLayoutManifest(root); err == nil {
		t.Fatal("invalid layout marker was accepted")
	}
}

func TestPullImageLayoutDownloadsAndVerifiesBlobs(t *testing.T) {
	root := filepath.Join(t.TempDir(), "layout")
	manifestBytes, manifest, blobs := createTestOCILayout(t, filepath.Join(t.TempDir(), "source"))
	base, server := ociServer(t, manifestBytes, blobs)
	defer server.Close()
	reference, err := parseImageReference("registry.example.com/team/image:stable")
	if err != nil {
		t.Fatal(err)
	}
	if err := pullImageLayout(root, reference, base, "secret-token", time.Second*2); err != nil {
		t.Fatal(err)
	}
	gotBytes, gotManifest, err := readLayoutManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(manifestBytes) || len(gotManifest.Layers) != len(manifest.Layers) {
		t.Fatalf("pulled manifest=%+v", gotManifest)
	}
	for _, item := range append(append([]descriptor(nil), manifest.Layers...), manifest.Config) {
		path, err := descriptorPath(root, item)
		if err != nil {
			t.Fatal(err)
		}
		contents, err := os.ReadFile(path)
		if err != nil || int64(len(contents)) != item.Size || digestBytes(contents) != item.Digest {
			t.Fatalf("pulled blob %q size=%d err=%v", item.Digest, len(contents), err)
		}
	}
}

func TestUploadLayoutPublishesBlobsAndManifest(t *testing.T) {
	root := t.TempDir()
	manifestBytes, manifest, _ := createTestOCILayout(t, root)
	var uploaded int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			http.Error(w, "missing bearer", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/blobs/uploads/"):
			w.Header().Set("Location", "/v2/registry.example.com/team/image/blobs/uploads/session")
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/blobs/uploads/session"):
			_, _ = io.Copy(io.Discard, r.Body)
			uploaded++
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/stable"):
			body, _ := io.ReadAll(r.Body)
			if string(body) != string(manifestBytes) {
				http.Error(w, "manifest mismatch", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	reference, err := parseImageReference("registry.example.com/team/image:stable")
	if err != nil {
		t.Fatal(err)
	}
	if err := uploadLayout(root, reference, base, "secret-token", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if want := len(manifest.Layers) + 1; uploaded != want {
		t.Fatalf("uploaded blobs=%d, want %d", uploaded, want)
	}
}

func TestUploadLayoutRejectsUnsafeLocationAndMalformedLayout(t *testing.T) {
	root := t.TempDir()
	_, _, _ = createTestOCILayout(t, root)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://attacker.example.com/upload")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	reference, _ := parseImageReference("registry.example.com/team/image:stable")
	if err := uploadLayout(root, reference, base, "", time.Second); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("unsafe upload location error=%v", err)
	}
	if err := uploadLayout(filepath.Join(root, "missing"), reference, base, "", time.Second); err == nil {
		t.Fatal("upload accepted a missing layout")
	}
}

func TestPullImageLayoutRejectsManifestAndBlobIntegrityFailures(t *testing.T) {
	reference, err := parseImageReference("registry.example.com/team/image:stable")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("manifest digest mismatch", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
			_, _ = io.WriteString(w, `{"schemaVersion":2}`)
		}))
		defer server.Close()
		base, _ := url.Parse(server.URL)
		if err := pullImageLayout(t.TempDir(), reference, base, "", time.Second); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("manifest integrity error = %v", err)
		}
	})
	t.Run("blob digest mismatch", func(t *testing.T) {
		configData := []byte(`{"architecture":"amd64","os":"linux"}`)
		config := descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: digestBytes(configData), Size: int64(len(configData))}
		manifest, err := json.Marshal(imageManifest{SchemaVersion: 2, Config: config})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/manifests/") {
				w.Header().Set("Docker-Content-Digest", digestBytes(manifest))
				_, _ = w.Write(manifest)
				return
			}
			_, _ = io.WriteString(w, `{"architecture":"wrong","os":"linux"}`)
		}))
		defer server.Close()
		base, _ := url.Parse(server.URL)
		if err := pullImageLayout(t.TempDir(), reference, base, "", time.Second); err == nil || !strings.Contains(err.Error(), "verification") {
			t.Fatalf("blob integrity error = %v", err)
		}
	})
}

func TestRunImageCommandValidatesArgumentsReferencesAndTimeout(t *testing.T) {
	base, _ := url.Parse("https://registry.example.com")
	for _, test := range []struct {
		name    string
		command string
		args    []string
		timeout string
		want    int
		message string
	}{
		{name: "missing copy destination", command: "copy", args: []string{"registry.example.com/team/image"}, want: 2, message: "requires 2"},
		{name: "invalid source reference", command: "pull", args: []string{"unsafe", "layout"}, want: 2, message: "invalid image reference"},
		{name: "invalid destination reference", command: "copy", args: []string{"registry.example.com/team/image", "unsafe"}, want: 2, message: "invalid destination"},
		{name: "invalid timeout", command: "rm", args: []string{"registry.example.com/team/image"}, timeout: "never", want: 78, message: "invalid server timeout"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			config := defaultClientConfig()
			if test.timeout != "" {
				config.Server.Timeout = test.timeout
			}
			code := runImageCommand(test.command, test.args, &stdout, &stderr, base, clientOptions{output: "plain"}, config)
			if code != test.want || !strings.Contains(stderr.String(), test.message) {
				t.Fatalf("runImageCommand code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunImageCommandRejectsUnsupportedUserContext(t *testing.T) {
	base, _ := url.Parse("https://registry.example.com")
	for _, imageType := range []string{"oci", "incus"} {
		var stdout, stderr bytes.Buffer
		code := runImageCommand("pull", []string{"registry.example.com/team/image:tag", "layout"}, &stdout, &stderr, base, clientOptions{imageType: imageType, user: "@alice"}, defaultClientConfig())
		if code != 2 || !strings.Contains(stderr.String(), "--user is not supported") {
			t.Errorf("%s operation with --user code=%d stderr=%q", imageType, code, stderr.String())
		}
	}
}

func TestImageResponseDetectsRevokedToken(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"TOKEN_REVOKED"}}`))}
	if err := imageResponseError("pull image", response); err != errClientTokenRevoked {
		t.Fatalf("revoked image response error=%v", err)
	}
}

func TestRemoveRemoteImageResolvesDigestAndDeletesManifest(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	var deleteSeen bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Docker-Content-Digest", digest)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, digest) {
			deleteSeen = true
			w.WriteHeader(http.StatusAccepted)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	reference, _ := parseImageReference("registry.example.com/team/image:stable")
	if err := removeRemoteImage(reference, base, "", time.Second); err != nil {
		t.Fatal(err)
	}
	if !deleteSeen {
		t.Fatal("remote digest was not deleted")
	}
}

func TestWritePrivateFileRefusesSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := writePrivateFile(link, []byte("unsafe")); err == nil {
		t.Fatal("symbolic link overwrite was accepted")
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != "safe" {
		t.Fatalf("target contents=%q err=%v", contents, err)
	}
}

func createTestOCILayout(t *testing.T, root string) ([]byte, imageManifest, []descriptor) {
	t.Helper()
	configData := []byte(`{"architecture":"amd64","os":"linux"}`)
	layerData := []byte("layer data")
	config := descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: digestBytes(configData), Size: int64(len(configData))}
	layer := descriptor{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: digestBytes(layerData), Size: int64(len(layerData))}
	manifest := imageManifest{SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json", Config: config, Layers: []descriptor{layer}}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestDescriptor := descriptor{MediaType: manifest.MediaType, Digest: digestBytes(manifestBytes), Size: int64(len(manifestBytes))}
	if err := writeLayoutMetadata(root, manifestDescriptor, manifestBytes); err != nil {
		t.Fatal(err)
	}
	for _, blob := range []struct {
		item     descriptor
		contents []byte
	}{{config, configData}, {layer, layerData}} {
		path, err := descriptorPath(root, blob.item)
		if err != nil {
			t.Fatal(err)
		}
		if err := writePrivateFile(path, blob.contents); err != nil {
			t.Fatal(err)
		}
	}
	return manifestBytes, manifest, []descriptor{config, layer}
}

func ociServer(t *testing.T, manifest []byte, blobs []descriptor) (*url.URL, *httptest.Server) {
	t.Helper()
	content := make(map[string][]byte)
	for _, item := range blobs {
		data := []byte(`{"architecture":"amd64","os":"linux"}`)
		if item.MediaType == "application/vnd.oci.image.layer.v1.tar" {
			data = []byte("layer data")
		}
		content[item.Digest] = data
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			http.Error(w, "missing bearer", http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", digestBytes(manifest))
			_, _ = w.Write(manifest)
			return
		}
		for digest, data := range content {
			if strings.Contains(r.URL.Path, digest) {
				_, _ = w.Write(data)
				return
			}
		}
		http.NotFound(w, r)
	}))
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return base, server
}

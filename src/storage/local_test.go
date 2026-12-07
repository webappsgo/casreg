package storage

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestLocalStorageStoresVerifiedContentByDigest(t *testing.T) {
	store := &localStore{base: t.TempDir()}
	content := "immutable registry layer"
	digest, err := store.Put("library", "team/app", strings.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	exists, err := store.Exists("library", "team/app", digest)
	if err != nil || !exists {
		t.Fatalf("Exists = %v, %v", exists, err)
	}
	reader, err := store.Get("library", "team/app", digest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	got, err := io.ReadAll(reader)
	if err != nil || string(got) != content {
		t.Fatalf("Get = %q, %v", got, err)
	}
	listed, err := store.List("library", "team/app")
	if err != nil || len(listed) != 1 || listed[0] != digest {
		t.Fatalf("List = %#v, %v", listed, err)
	}
	if err := store.Delete("library", "team/app", digest); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete("library", "team/app", digest); err != nil {
		t.Fatalf("repeated Delete should be idempotent: %v", err)
	}
}

func TestLocalStorageRejectsTraversalAndInvalidDigests(t *testing.T) {
	store := &localStore{base: t.TempDir()}
	for _, test := range []struct {
		registry   string
		repository string
		digest     string
	}{
		{registry: "..", repository: "team/app", digest: "sha256:" + strings.Repeat("a", 64)},
		{registry: "library", repository: "../outside", digest: "sha256:" + strings.Repeat("a", 64)},
		{registry: "library", repository: "team/app", digest: "../../outside"},
	} {
		if _, err := store.Get(test.registry, test.repository, test.digest); err == nil {
			t.Errorf("Get accepted unsafe key %#v", test)
		}
	}
	if _, err := store.Put("library", "../outside", strings.NewReader("data"), 4); err == nil {
		t.Fatal("Put accepted a traversal path")
	}
}

func TestLocalStorageRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "library")); err != nil {
		t.Skipf("symlink is unavailable: %v", err)
	}
	store := &localStore{base: root}
	if _, err := store.Put("library", "team/app", strings.NewReader("outside"), 7); err == nil {
		t.Fatal("Put followed a directory symlink outside the storage root")
	}
}

func TestS3StoragePersistsVerifiedContent(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/casreg"), "/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodHead:
			if key == "" {
				w.WriteHeader(http.StatusOK)
				return
			}
			if value, ok := objects[key]; ok {
				w.Header().Set("Content-Length", fmt.Sprint(len(value)))
				w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
		case http.MethodPut:
			var value []byte
			var err error
			if strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
				value, err = readAWSChunked(r.Body)
			} else {
				value, err = io.ReadAll(r.Body)
			}
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			objects[key] = value
			sum := md5.Sum(value)
			w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				prefix := r.URL.Query().Get("prefix")
				_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>casreg</Name><Prefix>`)
				_ = xml.EscapeText(w, []byte(prefix))
				_, _ = fmt.Fprint(w, `</Prefix>`)
				for objectKey := range objects {
					if strings.HasPrefix(objectKey, prefix) {
						_, _ = fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", objectKey, len(objects[objectKey]))
					}
				}
				_, _ = fmt.Fprint(w, `</ListBucketResult>`)
				return
			}
			value, ok := objects[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(value)))
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			_, _ = w.Write(value)
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	cfg := &config.Config{}
	cfg.Storage.S3Endpoint = server.URL
	cfg.Storage.S3Bucket = "casreg"
	cfg.Storage.S3Region = "us-east-1"
	cfg.Storage.S3AccessKey = "test-access-" + t.Name()
	cfg.Storage.S3SecretKey = testutil.Credential(t, "")
	store, err := NewS3Storage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	content := "S3-backed OCI layer"
	digest, err := store.Put("library", "team/app", strings.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Get("library", "team/app", digest)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || string(data) != content {
		t.Fatalf("Get = %q, %v, %v", data, readErr, closeErr)
	}
	listed, err := store.List("library", "team/app")
	if err != nil || len(listed) != 1 || listed[0] != digest {
		t.Fatalf("List = %#v, %v", listed, err)
	}
	exists, err := store.Exists("library", "team/app", digest)
	if err != nil || !exists {
		t.Fatalf("Exists = %v, %v", exists, err)
	}
	if err := store.Delete("library", "team/app", digest); err != nil {
		t.Fatal(err)
	}
	exists, err = store.Exists("library", "team/app", digest)
	if err != nil || exists {
		t.Fatalf("Exists after Delete = %v, %v", exists, err)
	}
}

func TestS3ObjectKeyRejectsUnsafeSegments(t *testing.T) {
	for _, test := range []struct {
		registry   string
		repository string
		digest     string
	}{
		{registry: "..", repository: "team/app", digest: "sha256:" + strings.Repeat("a", 64)},
		{registry: "library", repository: "team/../app", digest: "sha256:" + strings.Repeat("a", 64)},
		{registry: "library", repository: "team/app", digest: "../../outside"},
	} {
		if _, err := s3ObjectKey(test.registry, test.repository, test.digest); err == nil {
			t.Errorf("s3ObjectKey accepted unsafe storage key %#v", test)
		}
	}
}

func readAWSChunked(reader io.Reader) ([]byte, error) {
	buffered := bufio.NewReader(reader)
	var result []byte
	for {
		line, err := buffered.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sizeText := strings.SplitN(strings.TrimSpace(line), ";", 2)[0]
		size, err := strconv.ParseInt(sizeText, 16, 64)
		if err != nil {
			return nil, err
		}
		if size == 0 {
			return result, nil
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(buffered, chunk); err != nil {
			return nil, err
		}
		result = append(result, chunk...)
		if _, err := io.ReadFull(buffered, make([]byte, 2)); err != nil {
			return nil, err
		}
	}
}

func TestNFSStorageRequiresAnExistingAbsoluteDirectory(t *testing.T) {
	if _, err := NewNFSStorage(&config.Config{}); err == nil {
		t.Fatal("NFS accepted a missing server and mount path")
	}
	if _, err := newMountedNFSStore("nfs.example.com:/images", "relative"); err == nil {
		t.Fatal("NFS accepted a relative mount path")
	}
	root := t.TempDir()
	if _, err := newMountedNFSStore("nfs.example.com:/images", root); err == nil {
		t.Fatal("NFS accepted an ordinary local directory as a mounted export")
	}
}

func TestNFSMountInfoParsing(t *testing.T) {
	mount, source, ok := nfsMountFields("42 31 0:50 / /mnt/images\\040repo rw,relatime - nfs4 nfs.example.com:/images rw,vers=4.2")
	if !ok || mount != "/mnt/images repo" || source != "nfs.example.com:/images" {
		t.Fatalf("nfsMountFields = %q, %q, %v", mount, source, ok)
	}
}

package storage

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/webappsgo/casreg/src/config"
)

const s3RequestTimeout = 30 * time.Minute

type s3Store struct {
	client *minio.Client
	bucket string
}

type s3ObjectReader struct {
	object *minio.Object
	cancel context.CancelFunc
}

func (r *s3ObjectReader) Read(value []byte) (int, error) { return r.object.Read(value) }

func (r *s3ObjectReader) Close() error {
	r.cancel()
	return r.object.Close()
}

func newS3Store(cfg *config.Config) (Storage, error) {
	endpoint, secure := strings.TrimSpace(cfg.Storage.S3Endpoint), cfg.Storage.S3UseSSL
	if strings.Contains(endpoint, "://") {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid S3 endpoint")
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid S3 endpoint")
		}
		endpoint, secure = parsed.Host, parsed.Scheme == "https"
	} else {
		parsed, err := url.Parse("//" + endpoint)
		if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid S3 endpoint")
		}
		endpoint = parsed.Host
	}
	if endpoint == "" || cfg.Storage.S3Bucket == "" || cfg.Storage.S3Region == "" || cfg.Storage.S3AccessKey == "" || cfg.Storage.S3SecretKey == "" {
		return nil, fmt.Errorf("S3 endpoint, bucket, region, access key, and secret key are required")
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.Storage.S3AccessKey, cfg.Storage.S3SecretKey, ""),
		Secure: secure,
		Region: cfg.Storage.S3Region,
	})
	if err != nil {
		return nil, fmt.Errorf("configure S3 client: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	exists, err := client.BucketExists(ctx, cfg.Storage.S3Bucket)
	if err != nil {
		return nil, fmt.Errorf("check S3 bucket: %w", err)
	}
	if !exists {
		return nil, fmt.Errorf("configured S3 bucket does not exist")
	}
	return &s3Store{client: client, bucket: cfg.Storage.S3Bucket}, nil
}

func s3ObjectKey(registry, repository, digest string) (string, error) {
	if !validPathSegment(registry) || !validDigest(digest) {
		return "", fmt.Errorf("invalid storage key")
	}
	parts := strings.Split(repository, "/")
	for _, part := range parts {
		if !validPathSegment(part) {
			return "", fmt.Errorf("invalid storage key")
		}
	}
	return strings.Join(append(append([]string{registry}, parts...), strings.Replace(digest, ":", "-", 1)), "/"), nil
}

func (s *s3Store) Get(registry, repository, digest string) (io.ReadCloser, error) {
	key, err := s3ObjectKey(registry, repository, digest)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s3RequestTimeout)
	object, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("S3 get: %w", err)
	}
	if _, err := object.Stat(); err != nil {
		cancel()
		_ = object.Close()
		return nil, fmt.Errorf("S3 get: %w", err)
	}
	return &s3ObjectReader{object: object, cancel: cancel}, nil
}

func (s *s3Store) Put(registry, repository string, r io.Reader, size int64) (string, error) {
	if !validPathSegment(registry) {
		return "", fmt.Errorf("invalid storage key")
	}
	for _, part := range strings.Split(repository, "/") {
		if !validPathSegment(part) {
			return "", fmt.Errorf("invalid storage key")
		}
	}
	tempBase := filepath.Join(os.TempDir(), config.InternalOrg)
	if err := os.MkdirAll(tempBase, 0o755); err != nil {
		return "", fmt.Errorf("create S3 upload temp root: %w", err)
	}
	tempDir, err := os.MkdirTemp(tempBase, config.InternalName+"-")
	if err != nil {
		return "", fmt.Errorf("create S3 upload temp directory: %w", err)
	}
	defer func() { _ = os.Remove(tempDir) }()
	tmp, err := os.CreateTemp(tempDir, "upload-*")
	if err != nil {
		return "", fmt.Errorf("create S3 upload spool: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	digest, err := writeAndDigest(tmp, r)
	if err != nil {
		return "", fmt.Errorf("spool S3 upload: %w", err)
	}
	info, err := tmp.Stat()
	if err != nil {
		return "", fmt.Errorf("stat S3 upload spool: %w", err)
	}
	if size >= 0 && size != info.Size() {
		return "", fmt.Errorf("S3 upload size mismatch")
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind S3 upload spool: %w", err)
	}
	key, err := s3ObjectKey(registry, repository, digest)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s3RequestTimeout)
	defer cancel()
	if _, err := s.client.PutObject(ctx, s.bucket, key, tmp, info.Size(), minio.PutObjectOptions{ContentType: "application/octet-stream"}); err != nil {
		return "", fmt.Errorf("S3 put: %w", err)
	}
	return digest, nil
}

func (s *s3Store) Delete(registry, repository, digest string) error {
	key, err := s3ObjectKey(registry, repository, digest)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s3RequestTimeout)
	defer cancel()
	if err := s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("S3 delete: %w", err)
	}
	return nil
}

func (s *s3Store) Exists(registry, repository, digest string) (bool, error) {
	key, err := s3ObjectKey(registry, repository, digest)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s3RequestTimeout)
	defer cancel()
	_, err = s.client.StatObject(ctx, s.bucket, key, minio.StatObjectOptions{})
	if minio.ToErrorResponse(err).Code == "NoSuchKey" || minio.ToErrorResponse(err).Code == "NotFound" {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("S3 exists: %w", err)
	}
	return true, nil
}

func (s *s3Store) List(registry, repository string) ([]string, error) {
	prefix, err := s3ObjectKey(registry, repository, "sha256:"+strings.Repeat("0", 64))
	if err != nil {
		return nil, err
	}
	prefix = strings.TrimSuffix(prefix, "sha256-"+strings.Repeat("0", 64))
	ctx, cancel := context.WithTimeout(context.Background(), s3RequestTimeout)
	defer cancel()
	objects := s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: false})
	digests := make([]string, 0)
	for object := range objects {
		if object.Err != nil {
			return nil, fmt.Errorf("S3 list: %w", object.Err)
		}
		name := filepath.Base(object.Key)
		if strings.HasPrefix(name, "sha256-") {
			digest := strings.Replace(name, "sha256-", "sha256:", 1)
			if validDigest(digest) {
				digests = append(digests, digest)
			}
		}
	}
	return digests, nil
}

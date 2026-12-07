package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxManifestSize = 10 << 20

type imageReference struct {
	registry   string
	repository string
	tag        string
}

type imageLayout struct {
	Version string `json:"imageLayoutVersion"`
}

type imageIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Manifests     []descriptor `json:"manifests"`
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type imageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Config        descriptor   `json:"config,omitempty"`
	Layers        []descriptor `json:"layers,omitempty"`
	Manifests     []descriptor `json:"manifests,omitempty"`
}

func parseImageReference(value string) (imageReference, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "?#@") {
		return imageReference{}, errors.New("image reference must be registry/repository[:tag]")
	}
	firstSlash := strings.IndexByte(value, '/')
	if firstSlash <= 0 || firstSlash == len(value)-1 {
		return imageReference{}, errors.New("image reference must include a registry namespace and repository")
	}
	registry := value[:firstSlash]
	pathAndTag := value[firstSlash+1:]
	if strings.ContainsAny(registry, ":\\") || strings.Contains(pathAndTag, "\\") {
		return imageReference{}, errors.New("image reference contains an invalid path")
	}
	repository := pathAndTag
	tag := "latest"
	if colon := strings.LastIndexByte(pathAndTag, ':'); colon >= 0 {
		repository, tag = pathAndTag[:colon], pathAndTag[colon+1:]
		if tag == "" {
			return imageReference{}, errors.New("image tag is empty")
		}
	}
	for _, segment := range strings.Split(repository, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "?#") {
			return imageReference{}, errors.New("repository path is invalid")
		}
	}
	if registry == "." || registry == ".." || strings.ContainsAny(tag, "/?#") {
		return imageReference{}, errors.New("image reference is invalid")
	}
	return imageReference{registry: registry, repository: repository, tag: tag}, nil
}

func (reference imageReference) manifestPath() string {
	segments := []string{"v2", url.PathEscape(reference.registry)}
	for _, segment := range strings.Split(reference.repository, "/") {
		segments = append(segments, url.PathEscape(segment))
	}
	segments = append(segments, "manifests", url.PathEscape(reference.tag))
	return "/" + strings.Join(segments, "/")
}

func (reference imageReference) blobPath(digest string) string {
	segments := []string{"v2", url.PathEscape(reference.registry)}
	for _, segment := range strings.Split(reference.repository, "/") {
		segments = append(segments, url.PathEscape(segment))
	}
	return "/" + strings.Join(append(segments, "blobs", url.PathEscape(digest)), "/")
}

func readLayoutManifest(root string) ([]byte, imageManifest, error) {
	layoutBytes, err := os.ReadFile(filepath.Join(root, "oci-layout"))
	if err != nil {
		return nil, imageManifest{}, fmt.Errorf("read OCI layout marker: %w", err)
	}
	var layout imageLayout
	if err := json.Unmarshal(layoutBytes, &layout); err != nil || layout.Version != "1.0.0" {
		return nil, imageManifest{}, errors.New("OCI layout marker is invalid")
	}
	indexBytes, err := os.ReadFile(filepath.Join(root, "index.json"))
	if err != nil {
		return nil, imageManifest{}, fmt.Errorf("read OCI index: %w", err)
	}
	var index imageIndex
	if err := json.Unmarshal(indexBytes, &index); err != nil || index.SchemaVersion != 2 || len(index.Manifests) == 0 {
		return nil, imageManifest{}, errors.New("OCI image index is invalid or empty")
	}
	manifestPath, err := descriptorPath(root, index.Manifests[0])
	if err != nil {
		return nil, imageManifest{}, err
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, imageManifest{}, fmt.Errorf("read OCI image manifest: %w", err)
	}
	if int64(len(manifestBytes)) != index.Manifests[0].Size || digestBytes(manifestBytes) != index.Manifests[0].Digest {
		return nil, imageManifest{}, errors.New("OCI image manifest does not match its descriptor")
	}
	var manifest imageManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.SchemaVersion != 2 {
		return nil, imageManifest{}, errors.New("OCI image manifest is invalid")
	}
	return manifestBytes, manifest, nil
}

func descriptorPath(root string, item descriptor) (string, error) {
	algorithm, digest, ok := strings.Cut(item.Digest, ":")
	if !ok || algorithm != "sha256" || len(digest) != sha256.Size*2 {
		return "", errors.New("OCI descriptor has an invalid SHA-256 digest")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", errors.New("OCI descriptor has an invalid SHA-256 digest")
	}
	return filepath.Join(root, "blobs", algorithm, digest), nil
}

func digestBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func httpImageRequest(method string, target *url.URL, body io.Reader, length int64, token string, userAgent string, languages ...string) (*http.Request, error) {
	request, err := http.NewRequest(method, target.String(), body)
	if err != nil {
		return nil, err
	}
	request.ContentLength = length
	request.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	request.Header.Set("User-Agent", userAgent)
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		request.Header.Set("Accept-Language", languages[0])
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return request, nil
}

func imageResponseError(action string, response *http.Response) error {
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if readErr != nil {
		return fmt.Errorf("read %s error response: %w", action, readErr)
	}
	if response.StatusCode == http.StatusUnauthorized && isRevokedToken(body) {
		return errClientTokenRevoked
	}
	message := strings.TrimSpace(string(body))
	if message == "" {
		return fmt.Errorf("%s returned HTTP %d", action, response.StatusCode)
	}
	return fmt.Errorf("%s returned HTTP %d: %s", action, response.StatusCode, message)
}

func manifestURL(base *url.URL, reference imageReference) *url.URL {
	target := *base
	target.Path = strings.TrimRight(base.Path, "/") + reference.manifestPath()
	return &target
}

func blobURL(base *url.URL, reference imageReference, digest string) *url.URL {
	target := *base
	target.Path = strings.TrimRight(base.Path, "/") + reference.blobPath(digest)
	return &target
}

func uploadLayout(root string, reference imageReference, base *url.URL, token string, timeout time.Duration, languages ...string) error {
	manifestBytes, manifest, err := readLayoutManifest(root)
	if err != nil {
		return err
	}
	descriptors := append([]descriptor(nil), manifest.Layers...)
	if manifest.Config.Digest != "" {
		descriptors = append(descriptors, manifest.Config)
	}
	client := &http.Client{Timeout: timeout}
	for _, item := range descriptors {
		path, err := descriptorPath(root, item)
		if err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("open OCI blob: %w", err)
		}
		info, err := file.Stat()
		if err != nil || info.Size() != item.Size {
			_ = file.Close()
			return errors.New("OCI blob size does not match its descriptor")
		}
		start := *base
		segments := []string{"v2", url.PathEscape(reference.registry)}
		for _, segment := range strings.Split(reference.repository, "/") {
			segments = append(segments, url.PathEscape(segment))
		}
		start.Path = strings.TrimRight(base.Path, "/") + "/" + strings.Join(append(segments, "blobs", "uploads", ""), "/")
		startRequest, err := httpImageRequest(http.MethodPost, &start, nil, 0, token, projectName+"-cli/"+Version, languages...)
		if err != nil {
			_ = file.Close()
			return err
		}
		started, err := client.Do(startRequest)
		if err != nil {
			_ = file.Close()
			return err
		}
		location := started.Header.Get("Location")
		if started.StatusCode != http.StatusAccepted || location == "" {
			responseErr := imageResponseError("start blob upload", started)
			_ = started.Body.Close()
			_ = file.Close()
			return responseErr
		}
		_ = started.Body.Close()
		uploadURL, err := base.Parse(location)
		if err != nil || uploadURL.Host != base.Host || uploadURL.Scheme != base.Scheme {
			_ = file.Close()
			return errors.New("server returned an unsafe blob upload location")
		}
		query := uploadURL.Query()
		query.Set("digest", item.Digest)
		uploadURL.RawQuery = query.Encode()
		putRequest, err := httpImageRequest(http.MethodPut, uploadURL, file, item.Size, token, projectName+"-cli/"+Version, languages...)
		if err != nil {
			_ = file.Close()
			return err
		}
		putResponse, err := client.Do(putRequest)
		_ = file.Close()
		if err != nil {
			return err
		}
		if putResponse.StatusCode != http.StatusCreated {
			responseErr := imageResponseError("upload blob", putResponse)
			_ = putResponse.Body.Close()
			return responseErr
		}
		_ = putResponse.Body.Close()
	}
	manifestURL := manifestURL(base, reference)
	request, err := httpImageRequest(http.MethodPut, manifestURL, strings.NewReader(string(manifestBytes)), int64(len(manifestBytes)), token, projectName+"-cli/"+Version, languages...)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusCreated {
		return imageResponseError("publish image manifest", response)
	}
	return nil
}

func pullImageLayout(root string, reference imageReference, base *url.URL, token string, timeout time.Duration, languages ...string) error {
	client := &http.Client{Timeout: timeout}
	manifestRequest, err := httpImageRequest(http.MethodGet, manifestURL(base, reference), nil, 0, token, projectName+"-cli/"+Version, languages...)
	if err != nil {
		return err
	}
	manifestResponse, err := client.Do(manifestRequest)
	if err != nil {
		return err
	}
	if manifestResponse.StatusCode != http.StatusOK {
		responseErr := imageResponseError("fetch image manifest", manifestResponse)
		_ = manifestResponse.Body.Close()
		return responseErr
	}
	manifestBytes, err := io.ReadAll(io.LimitReader(manifestResponse.Body, maxManifestSize+1))
	_ = manifestResponse.Body.Close()
	if err != nil || len(manifestBytes) > maxManifestSize {
		return errors.New("image manifest could not be read or exceeds the size limit")
	}
	digest := manifestResponse.Header.Get("Docker-Content-Digest")
	if digest == "" {
		digest = digestBytes(manifestBytes)
	}
	if digestBytes(manifestBytes) != digest {
		return errors.New("image manifest digest does not match the server response")
	}
	manifest := descriptor{MediaType: manifestResponse.Header.Get("Content-Type"), Digest: digest, Size: int64(len(manifestBytes)), Annotations: map[string]string{"org.opencontainers.image.ref.name": reference.tag}}
	if err := writeLayoutMetadata(root, manifest, manifestBytes); err != nil {
		return err
	}
	if err := pullManifestDescriptors(client, root, reference, base, token, timeout, manifestBytes, languages...); err != nil {
		return err
	}
	return nil
}

func writeLayoutMetadata(root string, manifest descriptor, contents []byte) error {
	if err := os.MkdirAll(filepath.Join(root, "blobs", "sha256"), 0o700); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(root, "oci-layout"), []byte("{\"imageLayoutVersion\":\"1.0.0\"}\n")); err != nil {
		return err
	}
	index, err := json.MarshalIndent(imageIndex{SchemaVersion: 2, MediaType: "application/vnd.oci.image.index.v1+json", Manifests: []descriptor{manifest}}, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(root, "index.json"), append(index, '\n')); err != nil {
		return err
	}
	path, err := descriptorPath(root, manifest)
	if err != nil {
		return err
	}
	return writePrivateFile(path, contents)
}

func writePrivateFile(path string, contents []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to overwrite a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		return err
	}
	return nil
}

func pullManifestDescriptors(client *http.Client, root string, reference imageReference, base *url.URL, token string, timeout time.Duration, contents []byte, languages ...string) error {
	var manifest imageManifest
	if err := json.Unmarshal(contents, &manifest); err != nil || manifest.SchemaVersion != 2 {
		return errors.New("image manifest is invalid")
	}
	descriptors := append([]descriptor(nil), manifest.Layers...)
	if manifest.Config.Digest != "" {
		descriptors = append(descriptors, manifest.Config)
	}
	for _, item := range descriptors {
		path, err := descriptorPath(root, item)
		if err != nil {
			return err
		}
		if err := downloadBlob(client, root, reference, base, token, item, path, languages...); err != nil {
			return err
		}
	}
	for _, item := range manifest.Manifests {
		path, err := descriptorPath(root, item)
		if err != nil {
			return err
		}
		if err := downloadBlob(client, root, reference, base, token, item, path, languages...); err != nil {
			return err
		}
		child, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := pullManifestDescriptors(client, root, reference, base, token, timeout, child, languages...); err != nil {
			return err
		}
	}
	return nil
}

func downloadBlob(client *http.Client, root string, reference imageReference, base *url.URL, token string, item descriptor, destination string, languages ...string) error {
	if info, err := os.Stat(destination); err == nil && info.Size() == item.Size {
		return nil
	}
	request, err := httpImageRequest(http.MethodGet, blobURL(base, reference, item.Digest), nil, 0, token, projectName+"-cli/"+Version, languages...)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return imageResponseError("fetch image blob", response)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(destination); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to overwrite a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, item.Size+1))
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	actual := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if size != item.Size || actual != item.Digest {
		return errors.New("downloaded image blob failed size or digest verification")
	}
	return nil
}

func copyRemoteImage(source, destination imageReference, base *url.URL, token string, timeout time.Duration, languages ...string) error {
	paths, err := defaultClientPaths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(paths.CacheDir, 0o700); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(paths.CacheDir, "image-copy-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	if err := pullImageLayout(temporary, source, base, token, timeout, languages...); err != nil {
		return err
	}
	return uploadLayout(temporary, destination, base, token, timeout, languages...)
}

func removeRemoteImage(reference imageReference, base *url.URL, token string, timeout time.Duration, languages ...string) error {
	client := &http.Client{Timeout: timeout}
	request, err := httpImageRequest(http.MethodGet, manifestURL(base, reference), nil, 0, token, projectName+"-cli/"+Version, languages...)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	digest := response.Header.Get("Docker-Content-Digest")
	if response.StatusCode != http.StatusOK {
		responseErr := imageResponseError("resolve image tag", response)
		_ = response.Body.Close()
		return responseErr
	}
	_ = response.Body.Close()
	if digest == "" {
		return errors.New("server response did not include an image digest")
	}
	target := *manifestURL(base, reference)
	target.Path = strings.TrimSuffix(target.Path, url.PathEscape(reference.tag)) + url.PathEscape(digest)
	deleteRequest, err := httpImageRequest(http.MethodDelete, &target, nil, 0, token, projectName+"-cli/"+Version, languages...)
	if err != nil {
		return err
	}
	deleted, err := client.Do(deleteRequest)
	if err != nil {
		return err
	}
	defer func() { _ = deleted.Body.Close() }()
	if deleted.StatusCode != http.StatusAccepted && deleted.StatusCode != http.StatusNoContent {
		return imageResponseError("delete image manifest", deleted)
	}
	return nil
}

func runImageCommand(command string, args []string, stdout, stderr io.Writer, base *url.URL, options clientOptions, config clientConfig) int {
	if strings.TrimSpace(options.user) != "" {
		return reportError(stderr, 2, "unsupported image context", errors.New("--user is not supported for OCI or Incus image operations; use the token owner's context"))
	}
	incus := options.imageType == "incus"
	if options.imageType == "" {
		for _, argument := range args {
			if strings.HasPrefix(argument, "casreg:") || strings.HasPrefix(argument, "incus:") {
				incus = true
			}
		}
	}
	if incus {
		return runIncusImageCommand(command, args, stdout, stderr, base, options, config)
	}
	needed := 2
	if command == "rm" {
		needed = 1
	}
	if len(args) != needed {
		return reportError(stderr, 2, "invalid image command arguments", fmt.Errorf("%s requires %d argument(s)", command, needed))
	}
	token, err := resolveToken(options, config)
	if err != nil {
		return reportError(stderr, 2, "resolve API token", err)
	}
	timeout, err := parseTimeout(config.Server.Timeout)
	if err != nil {
		return reportError(stderr, 78, "invalid server timeout", err)
	}
	var operationErr error
	switch command {
	case "push":
		reference, parseErr := parseImageReference(args[1])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid image reference", parseErr)
		}
		operationErr = uploadLayout(args[0], reference, base, token, timeout, options.lang)
	case "pull":
		reference, parseErr := parseImageReference(args[0])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid image reference", parseErr)
		}
		operationErr = pullImageLayout(args[1], reference, base, token, timeout, options.lang)
	case "copy", "tag":
		source, parseErr := parseImageReference(args[0])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid source image reference", parseErr)
		}
		destination, parseErr := parseImageReference(args[1])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid destination image reference", parseErr)
		}
		operationErr = copyRemoteImage(source, destination, base, token, timeout, options.lang)
	case "rm":
		reference, parseErr := parseImageReference(args[0])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid image reference", parseErr)
		}
		operationErr = removeRemoteImage(reference, base, token, timeout, options.lang)
	}
	if operationErr != nil {
		if errors.Is(operationErr, errClientTokenRevoked) {
			if err := clearCachedToken(options.configPath); err != nil {
				return reportError(stderr, 74, "clear revoked token", err)
			}
			_, _ = fmt.Fprintf(stderr, "error: your API token has been revoked. Run '%s login' to re-authenticate.\n", binaryName())
			return 77
		}
		return reportError(stderr, statusExitCode(http.StatusInternalServerError), command+" image", operationErr)
	}
	_, err = fmt.Fprintf(stdout, "%s completed successfully.\n", command)
	if err != nil {
		return reportError(stderr, 74, "write image command result", err)
	}
	return 0
}

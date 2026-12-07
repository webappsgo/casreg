package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type incusReference struct {
	name string
}

type incusEnvelope struct {
	Type       string          `json:"type"`
	Status     string          `json:"status"`
	StatusCode int             `json:"status_code"`
	Metadata   json.RawMessage `json:"metadata"`
	Error      string          `json:"error"`
}

func runIncusImageCommand(command string, args []string, stdout, stderr io.Writer, base *url.URL, options clientOptions, config clientConfig) int {
	needed := 2
	if command == "push" {
		needed = 3
	}
	if command == "rm" {
		needed = 1
	}
	if len(args) != needed {
		return reportError(stderr, 2, "invalid Incus image arguments", fmt.Errorf("incus %s requires %d argument(s)", command, needed))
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
		destination, parseErr := parseIncusReference(args[2])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid Incus destination", parseErr)
		}
		operationErr = pushIncusImage(args[0], args[1], destination, base, token, timeout, options.lang)
	case "pull":
		reference, parseErr := parseIncusReference(args[0])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid Incus image reference", parseErr)
		}
		operationErr = pullIncusImage(args[1], reference, base, token, timeout, options.lang)
	case "copy", "tag":
		source, parseErr := parseIncusReference(args[0])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid Incus source", parseErr)
		}
		destination, parseErr := parseIncusReference(args[1])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid Incus destination", parseErr)
		}
		operationErr = manageIncusImage(command, source, &destination, base, token, timeout, config.Server.APIVersion, options.lang)
	case "rm":
		reference, parseErr := parseIncusReference(args[0])
		if parseErr != nil {
			return reportError(stderr, 2, "invalid Incus image reference", parseErr)
		}
		operationErr = manageIncusImage(command, reference, nil, base, token, timeout, config.Server.APIVersion, options.lang)
	default:
		return reportError(stderr, 2, "unsupported Incus operation", errors.New(command))
	}
	if operationErr != nil {
		if errors.Is(operationErr, errClientTokenRevoked) {
			if err := clearCachedToken(options.configPath); err != nil {
				return reportError(stderr, 74, "clear revoked token", err)
			}
			_, _ = fmt.Fprintf(stderr, "error: your API token has been revoked. Run '%s login' to re-authenticate.\n", binaryName())
			return 77
		}
		return reportError(stderr, statusExitCode(http.StatusInternalServerError), "Incus "+command, operationErr)
	}
	if _, err := fmt.Fprintf(stdout, "Incus %s completed successfully.\n", command); err != nil {
		return reportError(stderr, 74, "write Incus command result", err)
	}
	return 0
}

func parseIncusReference(value string) (incusReference, error) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "casreg:")
	value = strings.TrimPrefix(value, "incus:")
	if value == "" || strings.ContainsAny(value, "?#\\") {
		return incusReference{}, errors.New("incus reference must be an alias or fingerprint")
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return incusReference{}, errors.New("incus reference contains an invalid path")
		}
	}
	return incusReference{name: value}, nil
}

func incusPath(base *url.URL, path string) *url.URL {
	target := *base
	target.Path = strings.TrimRight(base.Path, "/") + path
	target.RawQuery = ""
	return &target
}

func incusRequest(ctx context.Context, client *http.Client, method string, target *url.URL, body io.Reader, contentType, token string, languages ...string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		request.Header.Set("Accept-Language", languages[0])
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return client.Do(request)
}

func readIncusEnvelope(response *http.Response) (incusEnvelope, error) {
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return incusEnvelope{}, err
	}
	var envelope incusEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return envelope, fmt.Errorf("decode Incus response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || envelope.Type == "error" {
		if response.StatusCode == http.StatusUnauthorized && isRevokedToken(data) {
			return envelope, errClientTokenRevoked
		}
		message := envelope.Error
		if message == "" {
			message = strings.TrimSpace(string(data))
		}
		return envelope, fmt.Errorf("incus API returned HTTP %d: %s", response.StatusCode, message)
	}
	return envelope, nil
}

func incusFingerprint(ctx context.Context, client *http.Client, base *url.URL, reference incusReference, token string, languages ...string) (string, error) {
	target := incusPath(base, "/1.0/images")
	target.RawQuery = "recursion=1"
	response, err := incusRequest(ctx, client, http.MethodGet, target, nil, "", token, languages...)
	if err != nil {
		return "", err
	}
	envelope, err := readIncusEnvelope(response)
	if err != nil {
		return "", err
	}
	var images []struct {
		Fingerprint string `json:"fingerprint"`
		Aliases     []struct {
			Name string `json:"name"`
		} `json:"aliases"`
	}
	if err := json.Unmarshal(envelope.Metadata, &images); err != nil {
		return "", fmt.Errorf("decode Incus image list: %w", err)
	}
	for _, image := range images {
		if strings.EqualFold(image.Fingerprint, reference.name) {
			return image.Fingerprint, nil
		}
		for _, alias := range image.Aliases {
			if alias.Name == reference.name {
				return image.Fingerprint, nil
			}
		}
	}
	return "", fmt.Errorf("incus image %q was not found", reference.name)
}

func pushIncusImage(metadataPath, rootfsPath string, reference incusReference, base *url.URL, token string, timeout time.Duration, languages ...string) error {
	metadata, err := os.Open(metadataPath)
	if err != nil {
		return fmt.Errorf("open Incus metadata archive: %w", err)
	}
	defer func() { _ = metadata.Close() }()
	rootfs, err := os.Open(rootfsPath)
	if err != nil {
		return fmt.Errorf("open Incus rootfs: %w", err)
	}
	defer func() { _ = rootfs.Close() }()
	pipeReader, pipeWriter := io.Pipe()
	writer := multipart.NewWriter(pipeWriter)
	contentType := writer.FormDataContentType()
	uploadErr := make(chan error, 1)
	go func() {
		for _, item := range []struct {
			name string
			file *os.File
		}{{"metadata", metadata}, {"rootfs", rootfs}} {
			header := make(textproto.MIMEHeader)
			header.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, item.name, filepath.Base(item.file.Name())))
			header.Set("Content-Type", "application/octet-stream")
			part, err := writer.CreatePart(header)
			if err == nil {
				_, err = io.Copy(part, item.file)
			}
			if err != nil {
				_ = pipeWriter.CloseWithError(err)
				uploadErr <- err
				return
			}
		}
		if err := writer.Close(); err != nil {
			_ = pipeWriter.CloseWithError(err)
			uploadErr <- err
			return
		}
		uploadErr <- pipeWriter.Close()
	}()
	client := &http.Client{Timeout: timeout}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	query := url.Values{"public": {"false"}, "alias": {reference.name}}
	target := incusPath(base, "/1.0/images")
	target.RawQuery = query.Encode()
	response, err := incusRequest(ctx, client, http.MethodPost, target, pipeReader, contentType, token, languages...)
	if err != nil {
		_ = pipeReader.CloseWithError(err)
		if uploadErr := <-uploadErr; uploadErr != nil {
			return fmt.Errorf("upload incus image: %w", uploadErr)
		}
		return err
	}
	if err := <-uploadErr; err != nil {
		_ = response.Body.Close()
		return err
	}
	envelope, err := readIncusEnvelope(response)
	if err != nil {
		return err
	}
	if envelope.Status == "Operation created" {
		var operation struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(envelope.Metadata, &operation); err != nil {
			return err
		}
		if operation.ID == "" {
			return errors.New("incus push did not return an operation ID")
		}
		if err := waitIncusOperation(ctx, client, base, operation.ID, token, languages...); err != nil {
			return err
		}
	}
	return nil
}

func waitIncusOperation(ctx context.Context, client *http.Client, base *url.URL, id, token string, languages ...string) error {
	if strings.ContainsAny(id, "/?#") {
		return errors.New("incus returned an invalid operation ID")
	}
	target := incusPath(base, "/1.0/operations/"+url.PathEscape(id)+"/wait")
	target.RawQuery = "timeout=30"
	for {
		response, err := incusRequest(ctx, client, http.MethodGet, target, nil, "", token, languages...)
		if err != nil {
			return err
		}
		envelope, err := readIncusEnvelope(response)
		if err != nil {
			return err
		}
		var operation struct {
			Status string `json:"status"`
			Error  string `json:"err"`
		}
		if err := json.Unmarshal(envelope.Metadata, &operation); err != nil {
			return fmt.Errorf("decode Incus operation status: %w", err)
		}
		switch strings.ToLower(operation.Status) {
		case "success":
			return nil
		case "failure":
			if operation.Error == "" {
				operation.Error = envelope.Error
			}
			return fmt.Errorf("incus operation failed: %s", operation.Error)
		case "running", "pending":
		default:
			return fmt.Errorf("incus operation returned unknown status %q", operation.Status)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Incus operation: %w", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func pullIncusImage(destination string, reference incusReference, base *url.URL, token string, timeout time.Duration, languages ...string) error {
	client := &http.Client{Timeout: timeout}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	fingerprint, err := incusFingerprint(ctx, client, base, reference, token, languages...)
	if err != nil {
		return err
	}
	target := incusPath(base, "/1.0/images/"+url.PathEscape(fingerprint)+"/export")
	response, err := incusRequest(ctx, client, http.MethodGet, target, nil, "", token, languages...)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return fmt.Errorf("read Incus export error response: %w", readErr)
		}
		if response.StatusCode == http.StatusUnauthorized && isRevokedToken(body) {
			return errClientTokenRevoked
		}
		return fmt.Errorf("export Incus image returned HTTP %d", response.StatusCode)
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return err
	}
	mediaType := response.Header.Get("Content-Type")
	_, params, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return fmt.Errorf("invalid Incus export content type: %w", err)
	}
	reader := multipart.NewReader(response.Body, params["boundary"])
	seen := make(map[string]struct{})
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Incus image export: %w", err)
		}
		name := filepath.Base(part.FileName())
		if name == "." || name == string(filepath.Separator) || name == "" {
			name = part.FormName()
		}
		if name == "lxd.tar.xz" {
			name = "metadata"
		}
		if name != "metadata" && name != "rootfs" && !strings.HasPrefix(name, "rootfs.") {
			_ = part.Close()
			continue
		}
		if _, ok := seen[name]; ok {
			_ = part.Close()
			return fmt.Errorf("incus export contains duplicate file %q", name)
		}
		seen[name] = struct{}{}
		if err := copyPrivateFile(filepath.Join(destination, name), part); err != nil {
			_ = part.Close()
			return err
		}
		_ = part.Close()
	}
	if _, ok := seen["metadata"]; !ok {
		return errors.New("incus export did not include image metadata")
	}
	return nil
}

func copyPrivateFile(path string, source io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(file, source)
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return closeErr
	}
	if err := os.Chmod(path, fs.FileMode(0o600)); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func manageIncusImage(command string, source incusReference, destination *incusReference, base *url.URL, token string, timeout time.Duration, apiVersion string, languages ...string) error {
	client := &http.Client{Timeout: timeout}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	fingerprint, err := incusFingerprint(ctx, client, base, source, token, languages...)
	if err != nil {
		return err
	}
	if command == "copy" {
		if destination == nil {
			return errors.New("incus copy destination is required")
		}
		payload, err := json.Marshal(map[string]string{"source": source.name, "destination": destination.name, "image_type": "incus"})
		if err != nil {
			return err
		}
		if apiVersion == "" {
			apiVersion = "v1"
		}
		target := incusPath(base, "/api/"+apiVersion+"/images/copies")
		response, err := incusRequest(ctx, client, http.MethodPost, target, bytes.NewReader(payload), "application/json", token, languages...)
		if err != nil {
			return err
		}
		_, err = readIncusEnvelope(response)
		return err
	}
	if command == "tag" {
		if destination == nil {
			return errors.New("incus tag destination is required")
		}
		target := incusPath(base, "/1.0/images/"+url.PathEscape(fingerprint)+"/aliases")
		payload, err := json.Marshal(map[string]any{"name": destination.name, "description": ""})
		if err != nil {
			return err
		}
		response, err := incusRequest(ctx, client, http.MethodPost, target, bytes.NewReader(payload), "application/json", token, languages...)
		if err != nil {
			return err
		}
		_, err = readIncusEnvelope(response)
		return err
	}
	if command == "rm" {
		target := incusPath(base, "/1.0/images/"+url.PathEscape(fingerprint))
		response, err := incusRequest(ctx, client, http.MethodDelete, target, nil, "", token, languages...)
		if err != nil {
			return err
		}
		_, err = readIncusEnvelope(response)
		return err
	}
	return fmt.Errorf("unsupported Incus image operation %q", command)
}

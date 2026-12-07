package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/webappsgo/casreg/src/common/theme"
)

var errClientTokenRevoked = errors.New("client API token was revoked or expired")

func runList(stdout, stderr io.Writer, baseURL *url.URL, options clientOptions, config clientConfig, resource string, args []string) int {
	path, err := clientResourcePath(options.user, resource, config.Server.APIVersion, args)
	if err != nil {
		return reportError(stderr, 2, "invalid user context", err)
	}
	query := url.Values{}
	query.Set("limit", fmt.Sprintf("%d", options.limit))
	path += "?" + query.Encode()
	return request(stdout, stderr, baseURL, options, config, http.MethodGet, path)
}

func clientResourcePath(user, resource, apiVersion string, args []string) (string, error) {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	if strings.ContainsAny(apiVersion, "/?#") {
		return "", errors.New("API version is invalid")
	}
	name := strings.TrimSpace(user)
	base := "/api/" + apiVersion
	if name == "" {
		base += "/users"
	} else if strings.HasPrefix(name, "@") {
		name = strings.TrimPrefix(name, "@")
		if name == "" {
			return "", errors.New("user context name is empty")
		}
		base += "/users/" + url.PathEscape(name)
	} else if strings.HasPrefix(name, "+") {
		name = strings.TrimPrefix(name, "+")
		if name == "" {
			return "", errors.New("organization context name is empty")
		}
		base += "/orgs/" + url.PathEscape(name)
	} else {
		if strings.ContainsAny(name, "/?#") {
			return "", errors.New("user or organization name is invalid")
		}
		base += "/users/" + url.PathEscape(name)
	}
	for index, argument := range args {
		allowRepositoryPath := (resource == "repositories" && index == 0) || (resource == "tags" && index == 1)
		if err := validateResourceArgument(argument, allowRepositoryPath); err != nil {
			return "", err
		}
	}
	switch resource {
	case "registries":
		if len(args) != 0 {
			return "", errors.New("registry listing does not accept path arguments")
		}
		return base + "/registries", nil
	case "repositories":
		switch len(args) {
		case 0:
			return base + "/repositories", nil
		case 1:
			if err := validateResourceArgument(args[0], false); err != nil {
				return "", err
			}
			return base + "/registries/" + url.PathEscape(args[0]) + "/repositories", nil
		default:
			return "", errors.New("repository listing accepts one registry argument")
		}
	case "tags":
		if len(args) != 2 {
			return "", errors.New("tag listing requires registry and repository arguments")
		}
		return base + "/registries/" + url.PathEscape(args[0]) + "/repositories/" + escapeRepositoryPath(args[1]) + "/tags", nil
	default:
		return "", errors.New("unsupported resource type")
	}
}

func validateResourceArgument(argument string, allowSlash bool) error {
	if argument == "" || strings.ContainsAny(argument, "?#\\") {
		return errors.New("resource path argument is invalid")
	}
	if !allowSlash && strings.Contains(argument, "/") {
		return errors.New("resource path argument is invalid")
	}
	for _, segment := range strings.Split(argument, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("resource path argument is invalid")
		}
	}
	return nil
}

func escapeRepositoryPath(repository string) string {
	segments := strings.Split(repository, "/")
	for index, segment := range segments {
		segments[index] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

func runSearch(stdout, stderr io.Writer, baseURL *url.URL, options clientOptions, config clientConfig, query string) int {
	if strings.TrimSpace(query) == "" {
		return reportError(stderr, 2, "search query required", errors.New("provide one or more search terms"))
	}
	values := url.Values{"q": {query}}
	values.Set("limit", fmt.Sprintf("%d", options.limit))
	if options.imageType != "" {
		if options.imageType != "oci" && options.imageType != "incus" {
			return reportError(stderr, 2, "invalid image type", errors.New("use oci or incus"))
		}
		values.Set("type", options.imageType)
	}
	if options.osFilter != "" {
		values.Set("os", options.osFilter)
	}
	if options.archFilter != "" {
		values.Set("architecture", options.archFilter)
	}
	apiVersion := config.Server.APIVersion
	if apiVersion == "" {
		apiVersion = "v1"
	}
	if strings.ContainsAny(apiVersion, "/?#") {
		return reportError(stderr, 78, "invalid API version", errors.New("server.api_version is invalid"))
	}
	path := "/api/" + apiVersion + "/search?" + values.Encode()
	return request(stdout, stderr, baseURL, options, config, http.MethodGet, path)
}

func writeResponse(destination io.Writer, source io.Reader, format string) error {
	return writeResponseColor(destination, source, format, false)
}

func writeResponseColor(destination io.Writer, source io.Reader, format string, color bool) error {
	data, err := io.ReadAll(io.LimitReader(source, 10<<20))
	if err != nil {
		return err
	}
	if format == "plain" {
		_, err = destination.Write(data)
		return err
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("server response is not valid JSON: %w", err)
	}
	if format == "json" {
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(destination, string(encoded))
		return err
	}
	if envelope, ok := value.(map[string]any); ok {
		if dataValue, exists := envelope["data"]; exists {
			value = dataValue
		}
	}
	writer := tabwriter.NewWriter(destination, 0, 4, 2, ' ', 0)
	switch rows := value.(type) {
	case []any:
		if len(rows) == 0 {
			_, err := io.WriteString(destination, "No results.\n")
			return err
		}
		columns := make(map[string]struct{})
		for _, row := range rows {
			if object, ok := row.(map[string]any); ok {
				for column := range object {
					columns[column] = struct{}{}
				}
			}
		}
		headers := make([]string, 0, len(columns))
		for column := range columns {
			headers = append(headers, column)
		}
		sort.Strings(headers)
		for index, header := range headers {
			if index > 0 {
				_, _ = io.WriteString(writer, "\t")
			}
			headerText := strings.ToUpper(header)
			if color {
				headerText = "\x1b[38;5;" + theme.TerminalPaletteDark.Primary + "m" + headerText + "\x1b[0m"
			}
			_, _ = io.WriteString(writer, headerText)
		}
		_, _ = io.WriteString(writer, "\n")
		for _, row := range rows {
			object, ok := row.(map[string]any)
			if !ok {
				encoded, _ := json.Marshal(row)
				_, _ = fmt.Fprintln(writer, string(encoded))
				continue
			}
			for index, header := range headers {
				if index > 0 {
					_, _ = io.WriteString(writer, "\t")
				}
				encoded, _ := json.Marshal(object[header])
				_, _ = io.WriteString(writer, strings.Trim(string(encoded), `"`))
			}
			_, _ = io.WriteString(writer, "\n")
		}
	default:
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(writer, string(encoded))
		if err != nil {
			return err
		}
	}
	return writer.Flush()
}

func parseTimeout(value string) (time.Duration, error) {
	timeout, err := time.ParseDuration(value)
	if err != nil || timeout <= 0 {
		return 0, errors.New("server.timeout must be a positive duration")
	}
	return timeout, nil
}

func statusExitCode(status int) int {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return 77
	case http.StatusNotFound:
		return 66
	case http.StatusBadRequest:
		return 65
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return 69
	default:
		return 1
	}
}

func isRevokedToken(body []byte) bool {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return false
	}
	var visit func(any) bool
	visit = func(current any) bool {
		switch item := current.(type) {
		case map[string]any:
			for key, child := range item {
				if strings.EqualFold(key, "code") {
					if code, ok := child.(string); ok && (code == "TOKEN_REVOKED" || code == "TOKEN_EXPIRED") {
						return true
					}
				}
				if visit(child) {
					return true
				}
			}
		case []any:
			for _, child := range item {
				if visit(child) {
					return true
				}
			}
		}
		return false
	}
	return visit(value)
}

func clearCachedToken(configPath string) error {
	config, err := loadClientConfig(configPath)
	if err != nil {
		return err
	}
	tokenFile := config.Auth.TokenFile
	config.Auth.Token = ""
	config.Auth.TokenFile = ""
	if err := saveClientConfig(configPath, config); err != nil {
		return err
	}
	paths, err := defaultClientPaths()
	if err != nil {
		return err
	}
	for _, path := range []string{paths.Token, tokenFile} {
		if path == "" {
			continue
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(paths.ConfigDir, path)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove cached token: %w", err)
		}
	}
	return nil
}

func reportError(stderr io.Writer, code int, action string, err error) int {
	_, _ = fmt.Fprintf(stderr, "%s: %s: %v\n", binaryName(), action, err)
	return code
}

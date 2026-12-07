package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	githubReleasePageSize       = 100
	githubReleaseMaxPages       = 10
	githubReleaseMaxBodyBytes   = 4 << 20
	githubReleaseRequestTimeout = 10 * time.Second
)

var (
	stableReleaseTagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaReleaseTagPattern   = regexp.MustCompile(`^([0-9]{14})-beta$`)
	repositoryPattern       = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

type githubRelease struct {
	TagName     string         `json:"tag_name"`
	Prerelease  bool           `json:"prerelease"`
	Draft       bool           `json:"draft"`
	PublishedAt time.Time      `json:"published_at"`
	Assets      []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type updateRelease struct {
	TagName     string
	Version     string
	PublishedAt time.Time
	Assets      []releaseAsset
}

// checkForUpdate queries the GitHub Releases API and returns the newest
// eligible release only when it is newer than the running build.
func checkForUpdate(ctx context.Context, client *http.Client, apiBaseURL, repository, currentVersion, channel string, buildEpoch int64, deferDays int, scheduled bool, now time.Time) (*updateRelease, error) {
	if !repositoryPattern.MatchString(repository) {
		return nil, errors.New("invalid update repository")
	}
	if channel != "stable" && channel != "beta" && channel != "devel" {
		return nil, fmt.Errorf("unsupported update channel %q", channel)
	}
	if deferDays < 0 || deferDays > 365 {
		return nil, errors.New("update defer days must be between 0 and 365")
	}
	base, err := url.Parse(apiBaseURL)
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("invalid GitHub API base URL")
	}
	if base.Scheme != "https" && (base.Scheme != "http" || !isLoopbackHost(base.Hostname())) {
		return nil, errors.New("GitHub API base URL must use HTTPS")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/repos/" + repository + "/releases"

	if client == nil {
		client = http.DefaultClient
	}
	boundedClient := *client
	if boundedClient.Timeout == 0 || boundedClient.Timeout > githubReleaseRequestTimeout {
		boundedClient.Timeout = githubReleaseRequestTimeout
	}
	if boundedClient.CheckRedirect == nil {
		apiHost := base.Host
		apiScheme := base.Scheme
		boundedClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
			if len(via) >= 5 || request.URL.Host != apiHost || request.URL.Scheme != apiScheme {
				return errors.New("GitHub release redirect left the API origin")
			}
			return nil
		}
	}
	requestCtx, cancel := context.WithTimeout(ctx, githubReleaseRequestTimeout)
	defer cancel()

	releases, err := fetchGitHubReleases(requestCtx, &boundedClient, base)
	if err != nil {
		return nil, err
	}
	selected, err := selectUpdateRelease(releases, currentVersion, channel, buildEpoch, deferDays, scheduled, now)
	if err != nil || selected == nil {
		return nil, err
	}
	return &updateRelease{TagName: selected.TagName, Version: releaseVersion(selected.TagName), PublishedAt: selected.PublishedAt, Assets: selected.Assets}, nil
}

func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
}

func fetchGitHubReleases(ctx context.Context, client *http.Client, endpoint *url.URL) ([]githubRelease, error) {
	var releases []githubRelease
	for page := 1; page <= githubReleaseMaxPages; page++ {
		pageURL := *endpoint
		query := pageURL.Query()
		query.Set("per_page", strconv.Itoa(githubReleasePageSize))
		query.Set("page", strconv.Itoa(page))
		pageURL.RawQuery = query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("create GitHub release request: %w", err)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "casreg-updater")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("request GitHub releases: %w", err)
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			return nil, nil
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("GitHub Releases API returned HTTP %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, githubReleaseMaxBodyBytes+1))
		closeErr := resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("read GitHub releases: %w", err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close GitHub release response: %w", closeErr)
		}
		if len(body) > githubReleaseMaxBodyBytes {
			return nil, errors.New("GitHub release response exceeds the size limit")
		}
		var batch []githubRelease
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		if err := decoder.Decode(&batch); err != nil {
			return nil, fmt.Errorf("parse GitHub releases: %w", err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return nil, errors.New("GitHub release response contains trailing data")
		}
		if len(batch) > githubReleasePageSize {
			return nil, errors.New("GitHub release response exceeds the page limit")
		}
		for _, release := range batch {
			if release.TagName == "" || release.PublishedAt.IsZero() {
				return nil, errors.New("GitHub release response contains an incomplete release")
			}
		}
		releases = append(releases, batch...)
		if len(batch) < githubReleasePageSize {
			return releases, nil
		}
	}
	return nil, errors.New("GitHub release listing exceeds the page limit")
}

func selectUpdateRelease(releases []githubRelease, currentVersion, channel string, buildEpoch int64, deferDays int, scheduled bool, now time.Time) (*githubRelease, error) {
	if channel != "stable" && channel != "beta" && channel != "devel" {
		return nil, fmt.Errorf("unsupported update channel %q", channel)
	}
	if deferDays < 0 || deferDays > 365 {
		return nil, errors.New("update defer days must be between 0 and 365")
	}
	if now.IsZero() {
		return nil, errors.New("update selection time is required")
	}
	if buildEpoch < 0 {
		return nil, errors.New("build epoch must not be negative")
	}

	eligible := make([]githubRelease, 0, len(releases))
	for _, release := range releases {
		if release.Draft || !matchesUpdateChannel(release, channel) {
			continue
		}
		if (channel == "stable" || channel == "beta") && scheduled && deferDays > 0 && now.Sub(release.PublishedAt) < time.Duration(deferDays)*24*time.Hour {
			continue
		}
		eligible = append(eligible, release)
	}
	if len(eligible) == 0 {
		return nil, nil
	}
	selected, err := newestReleaseForChannel(eligible, channel)
	if err != nil || selected == nil {
		return nil, err
	}
	if !isUpdateNewer(*selected, releases, currentVersion, buildEpoch) {
		return nil, nil
	}
	return selected, nil
}

func matchesUpdateChannel(release githubRelease, channel string) bool {
	if release.TagName == "devel" {
		return channel == "devel" && release.Prerelease
	}
	if _, ok := parseBetaReleaseTag(release.TagName); ok {
		return channel != "stable" && release.Prerelease
	}
	_, stable := parseStableReleaseTag(release.TagName)
	return stable && !release.Prerelease
}

func newestReleaseForChannel(releases []githubRelease, channel string) (*githubRelease, error) {
	var newestStable, newestBeta, newest *githubRelease
	for index := range releases {
		release := &releases[index]
		switch channel {
		case "stable":
			if _, ok := parseStableReleaseTag(release.TagName); !ok {
				continue
			}
			if newestStable == nil {
				newestStable = release
				continue
			}
			comparison, _ := compareStableReleaseTags(release.TagName, newestStable.TagName)
			if comparison > 0 {
				newestStable = release
			}
		case "beta":
			if _, ok := parseStableReleaseTag(release.TagName); ok {
				if newestStable == nil {
					newestStable = release
					continue
				}
				comparison, _ := compareStableReleaseTags(release.TagName, newestStable.TagName)
				if comparison > 0 {
					newestStable = release
				}
				continue
			}
			betaTime, ok := parseBetaReleaseTag(release.TagName)
			if ok && (newestBeta == nil || betaTime.After(mustParseBetaTag(newestBeta.TagName))) {
				newestBeta = release
			}
		case "devel":
			if newest == nil || release.PublishedAt.After(newest.PublishedAt) {
				newest = release
			}
		}
	}
	if channel == "stable" {
		return newestStable, nil
	}
	if channel == "devel" {
		return newest, nil
	}
	if newestStable == nil {
		return newestBeta, nil
	}
	if newestBeta == nil || !newestBeta.PublishedAt.After(newestStable.PublishedAt) {
		return newestStable, nil
	}
	return newestBeta, nil
}

func isUpdateNewer(candidate githubRelease, releases []githubRelease, currentVersion string, buildEpoch int64) bool {
	if candidate.TagName != "devel" && sameReleaseVersion(candidate.TagName, currentVersion) {
		return false
	}
	if candidate.TagName == "devel" && currentVersion == "devel" {
		return buildEpoch > 0 && candidate.PublishedAt.Unix() > buildEpoch
	}
	if candidateTag, ok := parseStableReleaseTag(candidate.TagName); ok {
		if currentTag, currentOK := parseStableReleaseTag(normalizeStableTag(currentVersion)); currentOK {
			return compareNumericVersions(candidateTag, currentTag) > 0
		}
	}
	if candidateTime, ok := parseBetaReleaseTag(candidate.TagName); ok {
		if currentTime, currentOK := parseBetaReleaseTag(currentVersion); currentOK {
			return candidateTime.After(currentTime)
		}
	}
	if currentPublished, ok := currentReleasePublishedAt(releases, currentVersion); ok {
		return candidate.PublishedAt.After(currentPublished)
	}
	if buildEpoch <= 0 {
		return false
	}
	return candidate.PublishedAt.Unix() > buildEpoch
}

func currentReleasePublishedAt(releases []githubRelease, currentVersion string) (time.Time, bool) {
	for _, release := range releases {
		if sameReleaseVersion(release.TagName, currentVersion) {
			return release.PublishedAt, true
		}
	}
	return time.Time{}, false
}

func sameReleaseVersion(tag, currentVersion string) bool {
	if tag == currentVersion {
		return true
	}
	if tagVersion, ok := parseStableReleaseTag(tag); ok {
		if currentTag, currentOK := parseStableReleaseTag(normalizeStableTag(currentVersion)); currentOK {
			return compareNumericVersions(tagVersion, currentTag) == 0
		}
	}
	if tagTime, ok := parseBetaReleaseTag(tag); ok {
		if currentTime, currentOK := parseBetaReleaseTag(currentVersion); currentOK {
			return tagTime.Equal(currentTime)
		}
	}
	return false
}

func releaseVersion(tag string) string {
	return strings.TrimPrefix(tag, "v")
}

func normalizeStableTag(version string) string {
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

func parseStableReleaseTag(tag string) ([3]uint64, bool) {
	match := stableReleaseTagPattern.FindStringSubmatch(tag)
	if len(match) != 4 {
		return [3]uint64{}, false
	}
	var version [3]uint64
	for index := range version {
		parsed, err := strconv.ParseUint(match[index+1], 10, 64)
		if err != nil {
			return [3]uint64{}, false
		}
		version[index] = parsed
	}
	return version, true
}

func compareStableReleaseTags(left, right string) (int, error) {
	leftVersion, leftOK := parseStableReleaseTag(left)
	rightVersion, rightOK := parseStableReleaseTag(right)
	if !leftOK || !rightOK {
		return 0, errors.New("invalid stable release tag")
	}
	return compareNumericVersions(leftVersion, rightVersion), nil
}

func compareNumericVersions(left, right [3]uint64) int {
	for index := range left {
		if left[index] < right[index] {
			return -1
		}
		if left[index] > right[index] {
			return 1
		}
	}
	return 0
}

func parseBetaReleaseTag(tag string) (time.Time, bool) {
	match := betaReleaseTagPattern.FindStringSubmatch(tag)
	if len(match) != 2 {
		return time.Time{}, false
	}
	parsed, err := time.Parse("20060102150405", match[1])
	if err != nil || parsed.Format("20060102150405") != match[1] {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func mustParseBetaTag(tag string) time.Time {
	parsed, _ := parseBetaReleaseTag(tag)
	return parsed
}

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSelectUpdateReleaseStableUsesSemVerAndScheduledDefer(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	releases := []githubRelease{
		{TagName: "v1.2.4", PublishedAt: now.Add(-40 * 24 * time.Hour)},
		{TagName: "v1.2.10", PublishedAt: now.Add(-5 * 24 * time.Hour)},
		{TagName: "v99.0.0", Prerelease: true, PublishedAt: now.Add(-90 * 24 * time.Hour)},
		{TagName: "not-a-version", PublishedAt: now.Add(-90 * 24 * time.Hour)},
	}
	candidate, err := selectUpdateRelease(releases, "v1.2.3", "stable", 0, 30, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.TagName != "v1.2.4" {
		t.Fatalf("scheduled stable candidate = %+v, want eligible v1.2.4", candidate)
	}
	candidate, err = selectUpdateRelease(releases, "v1.2.3", "stable", 0, 30, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.TagName != "v1.2.10" {
		t.Fatalf("manual stable candidate = %+v, want v1.2.10", candidate)
	}
}

func TestSelectUpdateReleaseBetaIsCumulativeAndStableWinsPublicationTie(t *testing.T) {
	stablePublished := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	betaPublished := stablePublished
	releases := []githubRelease{
		{TagName: "v2.0.0", PublishedAt: stablePublished},
		{TagName: "v1.99.0", PublishedAt: stablePublished.Add(time.Hour)},
		{TagName: "20261201120000-beta", Prerelease: true, PublishedAt: betaPublished},
		{TagName: "20261130120000-beta", Prerelease: true, PublishedAt: betaPublished.Add(24 * time.Hour)},
		{TagName: "devel", Prerelease: true, PublishedAt: betaPublished.Add(48 * time.Hour)},
	}
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	candidate, err := selectUpdateRelease(releases, "v1.0.0", "beta", 0, 0, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.TagName != "v2.0.0" {
		t.Fatalf("beta candidate = %+v, want stable v2.0.0 on publication tie", candidate)
	}
	candidate, err = selectUpdateRelease(releases, "v1.0.0", "devel", betaPublished.Unix(), 365, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.TagName != "devel" {
		t.Fatalf("devel candidate = %+v, want rolling devel release", candidate)
	}
}

func TestSelectUpdateReleaseUsesCurrentReleaseMetadataForCrossFormatComparison(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	currentPublished := now.Add(-24 * time.Hour)
	candidatePublished := now.Add(-12 * time.Hour)
	releases := []githubRelease{
		{TagName: "v1.2.3", PublishedAt: currentPublished},
		{TagName: "20261201120000-beta", Prerelease: true, PublishedAt: candidatePublished},
	}
	candidate, err := selectUpdateRelease(releases, "v1.2.3", "beta", 0, 0, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.TagName != "20261201120000-beta" {
		t.Fatalf("cross-format candidate = %+v, want later-published beta", candidate)
	}
	candidate, err = selectUpdateRelease(releases[1:], "v1.2.3", "beta", 0, 0, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if candidate != nil {
		t.Fatalf("candidate without running release metadata or build epoch = %+v, want none", candidate)
	}
}

func TestSelectUpdateReleaseUsesBuildEpochForRollingDevel(t *testing.T) {
	published := time.Unix(1_800_000_001, 0).UTC()
	release := []githubRelease{{TagName: "devel", Prerelease: true, PublishedAt: published}}
	candidate, err := selectUpdateRelease(release, "devel", "devel", published.Unix()-1, 0, false, published)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil {
		t.Fatal("newer rolling release was treated as current")
	}
	candidate, err = selectUpdateRelease(release, "devel", "devel", published.Unix(), 0, false, published)
	if err != nil {
		t.Fatal(err)
	}
	if candidate != nil {
		t.Fatalf("same-epoch rolling release = %+v, want none", candidate)
	}
}

func TestCheckForUpdateTreatsNotFoundAsCurrentAndBoundsHTTPResponse(t *testing.T) {
	now := time.Now().UTC()
	t.Run("not found", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()
		candidate, err := checkForUpdate(context.Background(), server.Client(), server.URL, "webappsgo/casreg", "v1.2.3", "stable", 0, 0, false, now)
		if err != nil || candidate != nil {
			t.Fatalf("404 result = candidate %v, error %v; want no update", candidate, err)
		}
	})
	t.Run("body too large", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, strings.Repeat("x", githubReleaseMaxBodyBytes+1))
		}))
		defer server.Close()
		if _, err := checkForUpdate(context.Background(), server.Client(), server.URL, "webappsgo/casreg", "v1.2.3", "stable", 0, 0, false, now); err == nil || !strings.Contains(err.Error(), "size limit") {
			t.Fatalf("oversized response error = %v, want size-limit error", err)
		}
	})
	t.Run("malformed response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `{ "tag_name":`)
		}))
		defer server.Close()
		if _, err := checkForUpdate(context.Background(), server.Client(), server.URL, "webappsgo/casreg", "v1.2.3", "stable", 0, 0, false, now); err == nil {
			t.Fatal("malformed release response was accepted")
		}
	})
	t.Run("strict tags and query bounds", func(t *testing.T) {
		var gotQuery string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode([]githubRelease{{TagName: "v1.2.4", PublishedAt: now}})
		}))
		defer server.Close()
		candidate, err := checkForUpdate(context.Background(), server.Client(), server.URL, "webappsgo/casreg", "v1.2.3", "stable", 0, 0, false, now)
		if err != nil {
			t.Fatal(err)
		}
		if candidate == nil || candidate.TagName != "v1.2.4" {
			t.Fatalf("candidate = %+v, want v1.2.4", candidate)
		}
		if !strings.Contains(gotQuery, "per_page=100") || !strings.Contains(gotQuery, "page=1") {
			t.Fatalf("GitHub query = %q, want bounded first page", gotQuery)
		}
	})
}

func TestReleaseVersionAndParsersAreStrict(t *testing.T) {
	if got := releaseVersion("v1.2.3"); got != "1.2.3" {
		t.Fatalf("releaseVersion() = %q, want v prefix removed", got)
	}
	for _, tag := range []string{"v01.2.3", "v1.2", "v1.2.3-rc1", "1.2.3"} {
		if _, ok := parseStableReleaseTag(tag); ok {
			t.Errorf("invalid stable tag %q parsed", tag)
		}
	}
	for _, tag := range []string{"20260230120000-beta", "2026120112000-beta", "20261201120000-beta.1"} {
		if _, ok := parseBetaReleaseTag(tag); ok {
			t.Errorf("invalid beta tag %q parsed", tag)
		}
	}
}

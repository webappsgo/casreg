package server

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

var submitControlPattern = regexp.MustCompile(`(?is)<(?:button|input)\b[^>]*\btype\s*=\s*["']submit["'][^>]*>`)

func TestAssetsOpenSupportsHandlerPaths(t *testing.T) {
	for _, path := range []string{
		"server/template/page/public.tmpl",
		"server/static/css/common.css",
		"server/static/js/app.js",
		"server/static/icons/icon-192.png",
		"server/static/icons/icon-maskable-512.png",
		"server/static/icons/favicon-16.png",
		"server/static/icons/ios-share.svg",
		"server/static/splash/iphone-1179x2556.png",
		"server/static",
		"server",
	} {
		t.Run(path, func(t *testing.T) {
			file, err := Assets.Open(path)
			if err != nil {
				t.Fatalf("open embedded asset: %v", err)
			}
			if err := file.Close(); err != nil {
				t.Fatalf("close embedded asset: %v", err)
			}
		})
	}
	if _, err := Assets.Open("missing.asset"); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing asset error = %v, want fs.ErrNotExist", err)
	}
}

func TestAssetStampUsesVersionAndShortCommit(t *testing.T) {
	SetBuildInfo("1.2.3", "abcdef012345")
	t.Cleanup(func() { SetBuildInfo("", "") })
	if got := AssetStamp(); got != "1.2.3-abcdef0" {
		t.Fatalf("asset stamp = %q", got)
	}
}

func TestTemplateSubmitControlsHaveTranslatedLoadingText(t *testing.T) {
	files := 0
	controls := 0
	err := fs.WalkDir(Assets, "template", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(name, ".tmpl") {
			return nil
		}
		files++
		source, err := fs.ReadFile(Assets, name)
		if err != nil {
			return err
		}
		for _, tag := range submitControlPattern.FindAllString(string(source), -1) {
			controls++
			attribute := strings.Index(tag, "data-loading-text=")
			if attribute < 0 || !strings.Contains(tag[attribute:], "{{t ") {
				return fmt.Errorf("%s has a submit control without translated data-loading-text: %s", name, tag)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 || controls == 0 {
		t.Fatalf("template scan found %d files and %d submit controls", files, controls)
	}
}

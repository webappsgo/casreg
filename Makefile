PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$(PWD)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$(dir $(PWD))")
endif
INTERNAL_ORG := $(shell sed -n 's/^internal_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_ORG),)
INTERNAL_ORG := $(PROJECT_ORG)
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")

TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
GO_TMP ?= $(PROJECT_TMP_DIR)/go/tmp
BINDIR := $(PROJECT_TMP_DIR)/go/bin
RELDIR := $(PROJECT_TMP_DIR)/go/release
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)
PLATFORM_REPO_URL := $(shell git remote get-url origin 2>/dev/null | sed -E 's#^git@([^:]+):#https://\1/#; s#^ssh://git@([^/]+)/#https://\1/#; s#\.git$$##')

LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)' -X 'github.com/webappsgo/casreg/src/config.InternalName=$(INTERNAL_NAME)' -X 'github.com/webappsgo/casreg/src/config.InternalOrg=$(INTERNAL_ORG)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)' -X 'github.com/webappsgo/casreg/src/config.InternalName=$(INTERNAL_NAME)' -X 'github.com/webappsgo/casreg/src/config.InternalOrg=$(INTERNAL_ORG)'
DEBUG_GCFLAGS := all=-N -l

GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n') \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app -v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod -v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app -e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) -e GOTMPDIR=$(GO_TMP) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
	-e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build test test-image release docker clean help

help: ## Show available targets
	@printf '\n  %s v%s\n\n' "$(PROJECT_NAME)" "$(VERSION)"
	@grep -E -- '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-38s- %s\n", $$1, $$2}'

build: clean ## Build debug binaries for all supported platforms
	@mkdir -p "$(BINDIR)" "$(GO_CACHE)" "$(GO_BUILD)" "$(GO_TMP)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy; go mod download; for platform in $(PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; ext=""; [ "$$os" != windows ] || ext=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-$$os-$$arch$$ext" ./src; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli-$$os-$$arch$$ext" ./src/client; done; GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)" ./src; GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli" ./src/client'

test: ## Run lint, vulnerability, unit, coverage, and binary checks; E2E_ONLY=1 runs only browser tests
ifeq ($(E2E_ONLY),1)
	@bash "$(PWD)/tests/e2e.sh"
else
	@mkdir -p "$(PROJECT_TMP_DIR)/runs" "$(GO_CACHE)" "$(GO_BUILD)" "$(GO_TMP)"
	@$(GO_DOCKER_RUN) casjaysdev/go:latest sh -c 'set -eu; run_dir=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); trap '\''rm -r -- "$$run_dir"'\'' EXIT; bash /app/tests/check_api_snapshot.sh; go mod download; go vet ./...; staticcheck ./...; golangci-lint run ./...; GOMEMLIMIT=4GiB govulncheck ./...; if ls /app/tests/*.sh >/dev/null 2>&1; then shellcheck /app/tests/*.sh; shfmt -d -i 2 -ci /app/tests/*.sh; fi; mkdir -p "$$run_dir/coverage"; go test -cover ./... -args -test.gocoverdir="$$run_dir/coverage"; go tool covdata textfmt -i="$$run_dir/coverage" -o="$$run_dir/coverage.out"; pct=$$(go tool cover -func="$$run_dir/coverage.out" | awk '\''/^total:/ {gsub("%", "", $$3); print int($$3)}'\''); [ "$$pct" -ge 60 ] || { echo "ERROR: coverage $$pct% is below 60%" >&2; exit 1; }; go build -buildvcs=false -o "$$run_dir/$(PROJECT_NAME)" ./src; go build -buildvcs=false -o "$$run_dir/$(PROJECT_NAME)-cli" ./src/client; "$$run_dir/$(PROJECT_NAME)" --shell --help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --shell help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --service --help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --service help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --maintenance --help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --maintenance help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --update --help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --update help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --help >/dev/null; "$$run_dir/$(PROJECT_NAME)" --version >/dev/null; "$$run_dir/$(PROJECT_NAME)-cli" --help >/dev/null; "$$run_dir/$(PROJECT_NAME)-cli" --version >/dev/null'
	@bash "$(PWD)/tests/run_tests.sh"
	@if [ "$(E2E)" = "1" ]; then bash "$(PWD)/tests/e2e.sh"; fi
	@if [ "$(INCUS)" = "1" ]; then bash "$(PWD)/tests/incus.sh"; fi
	@if [ "$(DOCS)" = "1" ]; then mkdir -p "$(PROJECT_TMP_DIR)/docs"; docker run --rm --name "$(PROJECT_NAME)-$$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" --network none --memory=2g --cpus=2 -v "$(PWD):/docs:ro" -v "$(PROJECT_TMP_DIR)/docs:/output" -w /docs squidfunk/mkdocs-material:latest build --strict --site-dir /output/site; fi
	@if [ "$(IMAGE_TEST)" = "1" ]; then [ -n "$(IMAGE_TEST_IMAGE)" ] || { echo "ERROR: IMAGE_TEST_IMAGE must name a prebuilt image." >&2; exit 2; }; IMAGE_ALREADY_BUILT=1 PROJECT_NAME="$(PROJECT_NAME)" bash "$(PWD)/tests/docker_image_packages.sh" "$(IMAGE_TEST_IMAGE)"; fi
endif

test-image: ## Probe a prebuilt container image; set IMAGE_TEST_IMAGE
	@[ -n "$(IMAGE_TEST_IMAGE)" ] || { echo "ERROR: IMAGE_TEST_IMAGE must name a prebuilt image." >&2; exit 2; }
	@IMAGE_ALREADY_BUILT=1 PROJECT_NAME="$(PROJECT_NAME)" bash "$(PWD)/tests/docker_image_packages.sh" "$(IMAGE_TEST_IMAGE)"


release: ## Build production binaries, source archive, and checksums
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi
	@mkdir -p "$(RELDIR)" "$(GO_CACHE)" "$(GO_BUILD)" "$(GO_TMP)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy; go mod download; for platform in $(PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; ext=""; [ "$$os" != windows ] || ext=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-$$os-$$arch$$ext" ./src; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-cli-$$os-$$arch$$ext" ./src/client; done; printf "%s\n" "$(VERSION)" > "$(RELDIR)/version.txt"; tar --exclude=.git --exclude=.github --exclude=.forgejo --exclude=.gitea --exclude=releases --exclude=binaries -czf "$(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz" -C /app .; cd "$(RELDIR)"; sha256sum $$(find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -printf "%f\n" | sort) > sha256.txt; sha512sum $$(find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -printf "%f\n" | sort) > sha512.txt'

docker: ## Build the local host-platform container image
	@docker buildx build --load --build-arg VERSION="$(VERSION)" --build-arg COMMIT_ID="$(COMMIT_ID)" --build-arg BUILD_DATE="$(BUILD_DATE)" --build-arg BUILD_EPOCH="$(BUILD_EPOCH)" --build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" --label maintainer="$(PROJECT_ORG)" --label org.opencontainers.image.vendor="$(PROJECT_ORG)" --label org.opencontainers.image.authors="$(PROJECT_ORG)" --label org.opencontainers.image.title="$(PROJECT_NAME)" --label org.opencontainers.image.base.name="$(PROJECT_NAME)" --label org.opencontainers.image.description="$(PROJECT_NAME) - standard image (alpine)" --label org.opencontainers.image.licenses="MIT" --label org.opencontainers.image.created="$(BUILD_DATE)" --label org.opencontainers.image.version="$(VERSION)" --label org.opencontainers.image.schema-version="$(VERSION)" --label org.opencontainers.image.revision="$(COMMIT_ID)" --label org.opencontainers.image.url="$(PLATFORM_REPO_URL)" --label org.opencontainers.image.source="$(PLATFORM_REPO_URL)" --label org.opencontainers.image.documentation="$(PLATFORM_REPO_URL)" --label org.opencontainers.image.vcs-type="Git" --label com.github.containers.toolbox="false" -t "$(REGISTRY):$(VERSION)" -t "$(REGISTRY):latest" -f docker/Dockerfile .
	@IMAGE_ALREADY_BUILT=1 PROJECT_NAME="$(PROJECT_NAME)" ./tests/docker_image_packages.sh "$(REGISTRY):$(VERSION)"

clean: ## Remove project build output from the project temp directory
	@for dir in "$(BINDIR)" "$(RELDIR)"; do if [ -d "$$dir" ]; then rm -r -- "$$dir"; fi; done

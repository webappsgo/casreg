package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/casreg/src/app"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server/metrics"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: openapi-snapshot <output-path>")
		os.Exit(2)
	}
	cfg, err := config.LoadFromDir("")
	if err != nil {
		fail("load configuration", err)
	}
	cfg.Version = "snapshot"
	exporter := metrics.NewExporter(cfg.Version, cfg.CommitID, cfg.BuildEpoch, time.Now(), nil, cfg)
	_, operations, err := app.NewRouterWithAPIOperations(cfg, nil, nil, metrics.NewStats(), exporter, time.Now())
	if err != nil {
		fail("build route registry", err)
	}
	document := operations.OpenAPISuperset(cfg.Application.Name+" API", cfg.Version, "")
	output, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		fail("encode OpenAPI document", err)
	}
	output = append(output, '\n')
	if err := os.MkdirAll(filepath.Dir(os.Args[1]), 0o755); err != nil {
		fail("create OpenAPI snapshot directory", err)
	}
	if err := os.WriteFile(os.Args[1], output, 0o644); err != nil {
		fail("write OpenAPI snapshot", err)
	}
}

func fail(action string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", action, err)
	os.Exit(1)
}

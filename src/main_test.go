package main

import (
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestConfigLoadParsesServerEntryFlags(t *testing.T) {
	cfg, err := config.Load([]string{"--help"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Help || cfg.Action != "help" {
		t.Fatalf("help result = %+v", cfg)
	}
}

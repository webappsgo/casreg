package main

import (
	"fmt"
	"os"
	"path/filepath"

	publicgraphql "github.com/webappsgo/casreg/src/graphql"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: graphql-schema-snapshot <output-path>")
		os.Exit(2)
	}
	schema, err := publicgraphql.NewSchema(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build GraphQL schema:", err)
		os.Exit(1)
	}
	output, err := publicgraphql.GenerateSchemaSDL(schema)
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate GraphQL schema:", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(os.Args[1]), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "create GraphQL snapshot directory:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[1], []byte(output), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write GraphQL snapshot:", err)
		os.Exit(1)
	}
}

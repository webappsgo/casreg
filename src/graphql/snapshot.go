package graphql

import (
	"fmt"
	"sort"
	"strings"

	gql "github.com/graphql-go/graphql"
)

// GenerateSchemaSDL prints the non-introspection GraphQL schema in a stable
// order for the committed schema snapshot and drift checks.
func GenerateSchemaSDL(schema gql.Schema) (string, error) {
	typeNames := make([]string, 0, len(schema.TypeMap()))
	for name := range schema.TypeMap() {
		if strings.HasPrefix(name, "__") || isBuiltinScalar(name) {
			continue
		}
		typeNames = append(typeNames, name)
	}
	sort.Strings(typeNames)
	var output strings.Builder
	for _, name := range typeNames {
		typeDefinition := schema.Type(name)
		switch definition := typeDefinition.(type) {
		case *gql.Scalar:
			writeDescription(&output, definition.Description(), "")
			fmt.Fprintf(&output, "scalar %s\n\n", name)
		case *gql.Object:
			writeDescription(&output, definition.Description(), "")
			fmt.Fprintf(&output, "type %s {\n", definition.Name())
			fields := definition.Fields()
			fieldNames := make([]string, 0, len(fields))
			for fieldName := range fields {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := fields[fieldName]
				writeDescription(&output, field.Description, "  ")
				fmt.Fprintf(&output, "  %s", fieldName)
				if len(field.Args) > 0 {
					argumentNames := make([]string, 0, len(field.Args))
					for _, argument := range field.Args {
						argumentNames = append(argumentNames, argument.Name())
					}
					sort.Strings(argumentNames)
					output.WriteByte('(')
					for index, argumentName := range argumentNames {
						if index > 0 {
							output.WriteString(", ")
						}
						for _, argument := range field.Args {
							if argument.Name() == argumentName {
								fmt.Fprintf(&output, "%s: %s", argumentName, argument.Type.String())
								break
							}
						}
					}
					output.WriteByte(')')
				}
				fmt.Fprintf(&output, ": %s\n", field.Type.String())
			}
			output.WriteString("}\n\n")
		default:
			return "", fmt.Errorf("GraphQL SDL generator does not support %T", typeDefinition)
		}
	}
	return strings.TrimRight(output.String(), "\n") + "\n", nil
}

func isBuiltinScalar(name string) bool {
	switch name {
	case "String", "Boolean", "Int", "Float", "ID":
		return true
	default:
		return false
	}
}

func writeDescription(output *strings.Builder, description, indent string) {
	if description != "" {
		fmt.Fprintf(output, "%s%q\n", indent, description)
	}
}

package graphql

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/graphql/language/parser"
	"github.com/graphql-go/graphql/language/source"
)

// QueryCost reports the number of selected fields and the deepest selection.
type QueryCost struct {
	Fields int
	Depth  int
}

// CheckComplexity parses a GraphQL document and enforces the public API limits.
func CheckComplexity(query string) (QueryCost, error) {
	if len(query) > MaxQueryBytes {
		return QueryCost{}, fmt.Errorf("query exceeds %d bytes", MaxQueryBytes)
	}
	src := source.NewSource(&source.Source{Body: []byte(query), Name: "GraphQL request"})
	document, err := parser.Parse(parser.ParseParams{Source: src})
	if err != nil {
		return QueryCost{}, err
	}
	fragments := map[string]*ast.FragmentDefinition{}
	for _, definition := range document.Definitions {
		if fragment, ok := definition.(*ast.FragmentDefinition); ok && fragment.Name != nil {
			fragments[fragment.Name.Value] = fragment
		}
	}
	cost := QueryCost{}
	for _, definition := range document.Definitions {
		if operation, ok := definition.(*ast.OperationDefinition); ok {
			if operation.Operation != ast.OperationTypeQuery {
				return QueryCost{}, fmt.Errorf("only query operations are supported")
			}
			maxFields, maxDepth := MaxFields, MaxDepth
			if isIntrospectionOperation(operation, fragments) {
				maxFields, maxDepth = MaxIntrospectionFields, MaxIntrospectionDepth
			}
			operationCost := QueryCost{}
			if err := countSelections(operation.SelectionSet, 1, fragments, map[string]bool{}, &operationCost, maxFields, maxDepth); err != nil {
				return QueryCost{}, err
			}
			cost.Fields += operationCost.Fields
			if operationCost.Depth > cost.Depth {
				cost.Depth = operationCost.Depth
			}
			if cost.Fields > MaxDocumentFields {
				return cost, fmt.Errorf("query exceeds the %d document field limit", MaxDocumentFields)
			}
		}
	}
	return cost, nil
}

func countSelections(set *ast.SelectionSet, depth int, fragments map[string]*ast.FragmentDefinition, visiting map[string]bool, cost *QueryCost, maxFields, maxDepth int) error {
	if set == nil {
		return nil
	}
	if depth > maxDepth {
		return fmt.Errorf("query exceeds the depth limit of %d", maxDepth)
	}
	if depth > cost.Depth {
		cost.Depth = depth
	}
	for _, selection := range set.Selections {
		switch node := selection.(type) {
		case *ast.Field:
			cost.Fields++
			if cost.Fields > maxFields {
				return fmt.Errorf("query exceeds the %d field limit", maxFields)
			}
			if err := countSelections(node.SelectionSet, depth+1, fragments, visiting, cost, maxFields, maxDepth); err != nil {
				return err
			}
		case *ast.InlineFragment:
			if err := countSelections(node.SelectionSet, depth, fragments, visiting, cost, maxFields, maxDepth); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			if node.Name == nil || visiting[node.Name.Value] {
				continue
			}
			fragment := fragments[node.Name.Value]
			if fragment == nil {
				continue
			}
			visiting[node.Name.Value] = true
			err := countSelections(fragment.SelectionSet, depth, fragments, visiting, cost, maxFields, maxDepth)
			delete(visiting, node.Name.Value)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func isIntrospectionOperation(operation *ast.OperationDefinition, fragments map[string]*ast.FragmentDefinition) bool {
	if operation.Name == nil || operation.Name.Value != "IntrospectionQuery" {
		return false
	}
	return introspectionSelectionsOnly(operation.SelectionSet, fragments, map[string]bool{})
}

func introspectionSelectionsOnly(set *ast.SelectionSet, fragments map[string]*ast.FragmentDefinition, visiting map[string]bool) bool {
	if set == nil || len(set.Selections) == 0 {
		return false
	}
	for _, selection := range set.Selections {
		switch node := selection.(type) {
		case *ast.Field:
			if node.Name == nil || !strings.HasPrefix(node.Name.Value, "__") {
				return false
			}
		case *ast.InlineFragment:
			if !introspectionSelectionsOnly(node.SelectionSet, fragments, visiting) {
				return false
			}
		case *ast.FragmentSpread:
			if node.Name == nil || visiting[node.Name.Value] {
				continue
			}
			fragment := fragments[node.Name.Value]
			if fragment == nil {
				return false
			}
			visiting[node.Name.Value] = true
			valid := introspectionSelectionsOnly(fragment.SelectionSet, fragments, visiting)
			delete(visiting, node.Name.Value)
			if !valid {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// IsComplexityError identifies failures that should use the complexity code.
func IsComplexityError(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "limit") || strings.Contains(err.Error(), "bytes"))
}

// PublicContext deliberately excludes request authentication values from the
// resolver context. Resolvers are therefore unable to depend on logged-in state.
type anonymousContext struct{ parent context.Context }

func (c anonymousContext) Deadline() (time.Time, bool) { return c.parent.Deadline() }
func (c anonymousContext) Done() <-chan struct{}       { return c.parent.Done() }
func (c anonymousContext) Err() error                  { return c.parent.Err() }
func (anonymousContext) Value(any) any                 { return nil }

// PublicContext preserves request cancellation without exposing authentication
// or other request-scoped values to public resolvers.
func PublicContext(parent ...context.Context) context.Context {
	ctx := context.Background()
	if len(parent) > 0 && parent[0] != nil {
		ctx = parent[0]
	}
	return anonymousContext{parent: ctx}
}

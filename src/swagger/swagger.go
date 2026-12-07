package swagger

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed openapi.json
var embeddedOpenAPISnapshot []byte

// OpenAPISnapshot returns a defensive copy of the committed route superset.
func OpenAPISnapshot() []byte {
	return append([]byte(nil), embeddedOpenAPISnapshot...)
}

// FilterMountedOperations keeps only operations active in the current router
// and sets the request-specific server origin on a generated OpenAPI superset.
func FilterMountedOperations(snapshot []byte, operationIDs []string, serverURL string) ([]byte, error) {
	var document map[string]any
	if err := json.Unmarshal(snapshot, &document); err != nil {
		return nil, fmt.Errorf("decode embedded OpenAPI document: %w", err)
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("embedded OpenAPI document has no paths object")
	}
	mounted := make(map[string]struct{}, len(operationIDs))
	for _, operationID := range operationIDs {
		mounted[operationID] = struct{}{}
	}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("OpenAPI path %q is not an object", path)
		}
		for method, rawOperation := range item {
			operation, ok := rawOperation.(map[string]any)
			if !ok {
				continue
			}
			operationID, _ := operation["operationId"].(string)
			if _, active := mounted[operationID]; !active {
				delete(item, method)
			}
		}
		if len(item) == 0 {
			delete(paths, path)
		}
	}
	if serverURL == "" {
		delete(document, "servers")
	} else {
		document["servers"] = []map[string]string{{"url": serverURL}}
	}
	output, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode served OpenAPI document: %w", err)
	}
	return output, nil
}

package swagger

import (
	"encoding/json"
	"testing"
)

func TestFilterMountedOperationsUsesRegistryAndOrigin(t *testing.T) {
	snapshot := []byte(`{"openapi":"3.1.0","paths":{"/api/v1/always":{"get":{"operationId":"getAlways"}},"/api/v1/optional":{"get":{"operationId":"getOptional","x-mounted-when":"feature.enabled"}}}}`)
	output, err := FilterMountedOperations(snapshot, []string{"getAlways"}, "https://registry.example.com/base")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(output, &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	if len(paths) != 1 || paths["/api/v1/always"] == nil {
		t.Fatalf("served OpenAPI paths = %#v", paths)
	}
	servers := document["servers"].([]any)
	if servers[0].(map[string]any)["url"] != "https://registry.example.com/base" {
		t.Fatalf("served OpenAPI servers = %#v", servers)
	}
}

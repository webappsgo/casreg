package middleware

import (
	"testing"

	"github.com/go-redis/redis/v8"
	"github.com/webappsgo/casreg/src/config"
)

func TestConfiguredRedisClientUsesUnixSocketURL(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), Redis: config.RedisConfig{
		Type: "valkey", Network: "unix", SocketPath: "/run/valkey/valkey.sock",
		Enabled: true, Password: "secret", Database: 2, PoolSize: 10, MinIdle: 2,
	}}
	client, err := NewConfiguredRedisClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	options, ok := client.(*redis.Client)
	if !ok {
		t.Fatalf("client type = %T, want *redis.Client", client)
	}
	if options.Options().Network != "unix" || options.Options().Addr != "/run/valkey/valkey.sock" || options.Options().DB != 2 || options.Options().Password != "secret" {
		t.Fatalf("Redis options = %+v", options.Options())
	}
}

func TestConfiguredRedisClientRejectsSocketPathTraversal(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), Redis: config.RedisConfig{
		SSL: true, TLSCA: "../../outside.pem", Host: "cache.example.com", Port: 6379,
	}}
	if _, err := NewConfiguredRedisClient(cfg); err == nil {
		t.Fatal("expected TLS path traversal to be rejected")
	}
}

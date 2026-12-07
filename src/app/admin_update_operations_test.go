package app

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/handler"
)

func TestAdminUpdateOperationsValidatePrivilegeAndQueueActions(t *testing.T) {
	processActions := make(chan processAction, 2)
	cfg := &config.Config{Version: "1.2.3", BuildEpoch: "invalid"}
	actions := newAdminUpdateActions(cfg, false, processActions)
	if _, err := actions.check(context.Background(), "stable"); err == nil || err.Error() != "build epoch is invalid" {
		t.Fatalf("invalid build epoch check error = %v", err)
	}
	var actionError handler.UpdateActionError
	if err := actions.apply(context.Background(), "1.2.4"); !errors.As(err, &actionError) || actionError.Code != "NOT_ELEVATED" || actionError.Status != http.StatusConflict {
		t.Fatalf("unprivileged apply error = %#v", err)
	}
	if err := actions.restart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-processActions; got != processActionRestart {
		t.Fatalf("queued process action = %v, want restart", got)
	}

	elevated := newAdminUpdateActions(cfg, true, processActions)
	if err := elevated.apply(context.Background(), "1.2.4"); err == nil || err.Error() != "build epoch is invalid" {
		t.Fatalf("invalid build epoch apply error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	processActions <- processActionRestart
	processActions <- processActionRestart
	if err := elevated.restart(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled restart error = %v", err)
	}
}

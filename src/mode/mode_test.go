package mode

import (
	"testing"
)

func resetAppModeStateForTest() {
	appModeState.Lock()
	appModeState.appMode = AppModeProduction
	appModeState.debugEnabled = false
	appModeState.debugExplicit = false
	appModeState.Unlock()
	updateAppModeProfilingSettings(false)
}

func TestAppModeNamesAndDevelopmentBehavior(t *testing.T) {
	resetAppModeStateForTest()
	tests := []struct {
		value    string
		want     AppMode
		wantName string
		wantDev  bool
	}{
		{value: "production", want: AppModeProduction, wantName: "production"},
		{value: "dev", want: AppModeDevelopment, wantName: "development", wantDev: true},
		{value: "devel", want: AppModeDevelopment, wantName: "development", wantDev: true},
		{value: "development", want: AppModeDevelopment, wantName: "development", wantDev: true},
		{value: "debug", want: AppModeDebug, wantName: "debug [debugging]", wantDev: true},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			resetAppModeStateForTest()
			SetAppMode(test.value)
			if got := GetCurrentAppMode(); got != test.want {
				t.Fatalf("current app mode = %v, want %v", got, test.want)
			}
			if got := GetAppModeString(); got != test.wantName {
				t.Fatalf("app mode display = %q, want %q", got, test.wantName)
			}
			if got := IsAppModeDev(); got != test.wantDev {
				t.Fatalf("development predicate = %t, want %t", got, test.wantDev)
			}
		})
	}
}

func TestExplicitDebugSettingOverridesDebugModeDefault(t *testing.T) {
	resetAppModeStateForTest()
	SetDebugEnabled(false)
	SetAppMode("debug")
	if IsDebugEnabled() || GetAppModeString() != "debug" {
		t.Fatalf("explicit debug off was overridden: enabled=%t display=%q", IsDebugEnabled(), GetAppModeString())
	}

	SetDebugEnabled(true)
	SetAppMode("production")
	if !IsDebugEnabled() || GetAppModeString() != "production [debugging]" {
		t.Fatalf("explicit debug on was lost: enabled=%t display=%q", IsDebugEnabled(), GetAppModeString())
	}
}

func TestFromEnvHonorsDebugAndModePrecedence(t *testing.T) {
	resetAppModeStateForTest()
	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "false")
	FromEnv()
	if GetCurrentAppMode() != AppModeDebug || IsDebugEnabled() {
		t.Fatalf("MODE=debug DEBUG=false yielded mode=%v debug=%t", GetCurrentAppMode(), IsDebugEnabled())
	}

	resetAppModeStateForTest()
	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "")
	FromEnv()
	if GetCurrentAppMode() != AppModeDebug || !IsDebugEnabled() {
		t.Fatalf("empty DEBUG should leave debug-mode default enabled: mode=%v debug=%t", GetCurrentAppMode(), IsDebugEnabled())
	}
}

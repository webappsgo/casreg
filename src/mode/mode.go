package mode

import (
	"log"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/webappsgo/casreg/src/config"
)

type AppMode int

const (
	AppModeProduction AppMode = iota
	AppModeDevelopment
	AppModeDebug
)

var appModeState = struct {
	sync.RWMutex
	appMode       AppMode
	debugEnabled  bool
	debugExplicit bool
}{appMode: AppModeProduction}

func (appMode AppMode) String() string {
	switch appMode {
	case AppModeDevelopment:
		return "development"
	case AppModeDebug:
		return "debug"
	default:
		return "production"
	}
}

func SetAppMode(value string) {
	appModeState.Lock()
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dev", "devel", "development":
		appModeState.appMode = AppModeDevelopment
	case "debug":
		appModeState.appMode = AppModeDebug
	default:
		appModeState.appMode = AppModeProduction
	}
	if appModeState.appMode == AppModeDebug && !appModeState.debugExplicit {
		appModeState.debugEnabled = true
	} else if !appModeState.debugExplicit {
		appModeState.debugEnabled = false
	}
	debugEnabled := appModeState.debugEnabled
	appModeState.Unlock()
	updateAppModeProfilingSettings(debugEnabled)
}

func SetDebugEnabled(enabled bool) {
	appModeState.Lock()
	appModeState.debugExplicit = true
	appModeState.debugEnabled = enabled
	appModeState.Unlock()
	updateAppModeProfilingSettings(enabled)
}

func GetCurrentAppMode() AppMode {
	appModeState.RLock()
	defer appModeState.RUnlock()
	return appModeState.appMode
}

func IsAppModeDev() bool {
	appModeState.RLock()
	defer appModeState.RUnlock()
	return appModeState.appMode == AppModeDevelopment || appModeState.appMode == AppModeDebug
}

func IsAppModeProd() bool {
	appModeState.RLock()
	defer appModeState.RUnlock()
	return appModeState.appMode == AppModeProduction
}

func IsDebugEnabled() bool {
	appModeState.RLock()
	defer appModeState.RUnlock()
	return appModeState.debugEnabled
}

func GetAppModeString() string {
	appModeState.RLock()
	defer appModeState.RUnlock()
	appModeName := appModeState.appMode.String()
	if appModeState.debugEnabled {
		appModeName += " [debugging]"
	}
	return appModeName
}

func FromEnv() {
	if appModeValue := strings.TrimSpace(os.Getenv("MODE")); appModeValue != "" {
		SetAppMode(appModeValue)
	}
	if debugValue, present := os.LookupEnv("DEBUG"); present && strings.TrimSpace(debugValue) != "" {
		debugEnabled, err := config.ParseBool(debugValue, false)
		if err != nil {
			log.Printf("invalid DEBUG value; ignoring it")
			return
		}
		SetDebugEnabled(debugEnabled)
	}
}

func updateAppModeProfilingSettings(debugEnabled bool) {
	if debugEnabled {
		runtime.SetBlockProfileRate(1)
		runtime.SetMutexProfileFraction(1)
		return
	}
	runtime.SetBlockProfileRate(0)
	runtime.SetMutexProfileFraction(0)
}

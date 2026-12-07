package i18n

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestKeyConsistency(t *testing.T) {
	if err := ValidateLocales(); err != nil {
		t.Fatal(err)
	}
	locales := Locales()
	if len(locales) < 6 {
		t.Fatalf("supported locale count = %d", len(locales))
	}
	for _, code := range []string{"en", "es", "fr", "ar", "de", "it"} {
		if !IsSupported(code) {
			t.Errorf("required locale %s is not supported", code)
		}
		if _, ok := LocaleJSON(code); !ok {
			t.Errorf("required locale %s has no embedded JSON", code)
		}
	}
	if Direction("ar") != "rtl" || Direction("ar-EG") != "rtl" || Direction("unknown") != "ltr" {
		t.Fatalf("locale direction did not use registry metadata")
	}
}

func TestLocalesFS(t *testing.T) {
	for _, code := range Codes() {
		data, ok := LocaleJSON(code)
		if !ok {
			t.Errorf("locale %s is not embedded", code)
			continue
		}
		if !json.Valid(data) {
			t.Errorf("locale %s is not valid JSON", code)
		}
	}
}

func TestValidateLocalesRejectsEmptyMessages(t *testing.T) {
	if err := validateMessageStrings("en", map[string]any{"common.save": " "}); err == nil {
		t.Fatal("empty translation passed validation")
	}
	if err := validateMessageStrings("en", map[string]any{"common.save": "Save"}); err != nil {
		t.Fatalf("valid translation failed validation: %v", err)
	}
}

func TestSubmitLoadingTextIsLocalized(t *testing.T) {
	want := map[string]string{
		"en": "Submitting…",
		"es": "Enviando…",
		"fr": "Envoi en cours…",
		"de": "Wird gesendet…",
		"it": "Invio in corso…",
		"ar": "جارٍ الإرسال…",
	}
	for language, expected := range want {
		if got := Translate(language, "common.loading_submit"); got != expected {
			t.Errorf("%s submit loading text = %q, want %q", language, got, expected)
		}
	}
}

func TestTranslationFallbackFormattingAndPluralRules(t *testing.T) {
	if got := Translate("es", "common.save"); got != "Guardar" {
		t.Fatalf("Spanish translation = %q", got)
	}
	if got := Translate("unsupported", "common.save"); got != "Save" {
		t.Fatalf("unsupported locale fallback = %q", got)
	}
	if got := TranslateFormat("en", "preferences.description", map[string]string{"app_name": "Casreg 50%"}); got != "Choose how this browser displays Casreg 50% and which optional cookies it accepts." {
		t.Fatalf("formatted translation = %q", got)
	}
	if got := TranslatePlural("ar", "plurals.items", 3); got != "3 عناصر" {
		t.Fatalf("Arabic plural = %q", got)
	}
	if got := TranslatePlural("fr", "plurals.items", 0); got != "0 élément" {
		t.Fatalf("French zero plural = %q", got)
	}
	if got := TranslatePlural("it", "plurals.items", 2_000_000); got != "2000000 elementi" {
		t.Fatalf("Italian many plural = %q", got)
	}
}

func TestFormatTimeUsesLocaleLayoutDigitsAndInputLocation(t *testing.T) {
	instant := time.Date(2024, time.December, 31, 14, 30, 0, 0, time.UTC)
	if got := FormatTime(instant, "en"); got != "12/31/2024 2:30 PM" {
		t.Fatalf("English datetime = %q", got)
	}
	if got := FormatTime(instant, "es"); got != "31/12/2024 14:30" {
		t.Fatalf("Spanish datetime = %q", got)
	}
	if got := FormatTime(instant, "ar"); got != "٣١/١٢/٢٠٢٤ ٢:٣٠ م" {
		t.Fatalf("Arabic datetime = %q", got)
	}
	if got := FormatDateInLocation(instant, "de", time.UTC); got != "31.12.2024" {
		t.Fatalf("German date = %q", got)
	}

	location := time.FixedZone("PST", -8*60*60)
	localInstant := instant.In(location)
	if got := FormatTime(localInstant, "en"); got != "12/31/2024 6:30 AM" {
		t.Fatalf("datetime in input location = %q", got)
	}
	if got := FormatTimeInLocation(instant, "en", location); got != "12/31/2024 6:30 AM" {
		t.Fatalf("datetime in explicit location = %q", got)
	}
	if got := FormatTime(instant, "unsupported"); got != "12/31/2024 2:30 PM" {
		t.Fatalf("unsupported locale datetime fallback = %q", got)
	}
}

func TestRequestTimeZonePrecedenceAndFallback(t *testing.T) {
	t.Setenv("TZ", "America/Los_Angeles")
	instant := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)

	if got := FormatTimeForRequest(instant, "en", "Asia/Tokyo", false); got != "01/01/2025 8:30 AM" {
		t.Fatalf("account timezone datetime = %q", got)
	}
	if got := FormatTimeForRequest(instant, "en", "Asia/Tokyo", true); got != "12/31/2024 11:30 PM" {
		t.Fatalf("Tor datetime = %q", got)
	}
	if got := FormatTimeForRequest(instant, "en", "", false); got != "12/31/2024 3:30 PM" {
		t.Fatalf("server TZ datetime = %q", got)
	}
	if got := FormatTimeForRequest(instant, "en", "No/Such_Zone", false); got != "12/31/2024 3:30 PM" {
		t.Fatalf("invalid account timezone fallback = %q", got)
	}

	t.Setenv("TZ", "")
	if got := FormatDateForRequest(instant, "en", "", false); got != "12/31/2024" {
		t.Fatalf("default server timezone date = %q", got)
	}
}

func TestAccountDateAndTimePreferencesOverrideLocaleLayouts(t *testing.T) {
	instant := time.Date(2024, time.December, 31, 23, 30, 45, 0, time.UTC)
	if got := FormatDateForRequestWithPreferences(instant, "en", "UTC", false, "DD/MM/YYYY", "UTC"); got != "31/12/2024" {
		t.Fatalf("custom date format = %q", got)
	}
	if got := FormatTimeForRequestWithPreferences(instant, "en", "UTC", false, "MM/DD/YYYY", "12h", "UTC"); got != "12/31/2024 11:30 PM" {
		t.Fatalf("custom date and 12-hour datetime = %q", got)
	}
	if got := FormatTimeForRequestWithPreferences(instant, "de", "UTC", false, "YYYY-MM-DD", "24h", "UTC"); got != "2024-12-31 23:30" {
		t.Fatalf("German custom 24-hour datetime = %q", got)
	}
	if got := FormatTimeForRequestWithPreferences(instant, "en", "Asia/Tokyo", true, "DD/MM/YYYY", "12h", "America/New_York"); got != "31/12/2024 11:30 PM" {
		t.Fatalf("Tor UTC date/time preference = %q", got)
	}
}

func TestTranslateHTTPError(t *testing.T) {
	if got := TranslateHTTPError("es", "METHOD_NOT_ALLOWED", http.StatusMethodNotAllowed); got != "Este método no está permitido." {
		t.Fatalf("translated HTTP error = %q", got)
	}
	if got := TranslateHTTPError("unsupported", "UNKNOWN", http.StatusInternalServerError); got != "The server encountered an internal error." {
		t.Fatalf("unsupported locale HTTP error = %q", got)
	}
}

func TestLangFromRequestPriorityAndFallback(t *testing.T) {
	request := httptest.NewRequest("GET", "/?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	request.Header.Set("Accept-Language", "ar")
	if got := LangFromRequest(request); got != "fr" {
		t.Fatalf("query language priority = %q", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	request.Header.Set("Accept-Language", "ar")
	if got := LangFromRequest(request); got != "de" {
		t.Fatalf("cookie language priority = %q", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "zz, ar;q=0.9, fr;q=0.4")
	if got := LangFromRequest(request); got != "ar" {
		t.Fatalf("Accept-Language match = %q", got)
	}
	request = httptest.NewRequest("GET", "/?lang=unsupported", nil)
	if got := LangFromRequest(request); got != "en" {
		t.Fatalf("unsupported query fallback = %q", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	if got := LangFromRequestWithDefault(request, "fr"); got != "fr" {
		t.Fatalf("configured default language = %q", got)
	}
	request.Header.Set("Accept-Language", "zz")
	if got := LangFromRequestWithDefault(request, "fr"); got != "fr" {
		t.Fatalf("configured fallback after unsupported header = %q", got)
	}
}

func TestResolveOutputLanguagePrecedenceAndFallback(t *testing.T) {
	tests := []struct {
		name       string
		flag       string
		configured string
		lcAll      string
		lang       string
		want       string
	}{
		{name: "flag wins", flag: "fr", configured: "de", lcAll: "ar_EG.UTF-8", lang: "it_IT.UTF-8", want: "fr"},
		{name: "configured wins", configured: "de", lcAll: "ar_EG.UTF-8", lang: "it_IT.UTF-8", want: "de"},
		{name: "LC_ALL locale", lcAll: "ar_EG.UTF-8", lang: "it_IT.UTF-8", want: "ar"},
		{name: "LANG locale", lang: "it_IT.UTF-8", want: "it"},
		{name: "unsupported flag falls back", flag: "pt-BR", configured: "fr", lang: "de_DE.UTF-8", want: "en"},
		{name: "automatic config defers to environment", configured: "auto", lang: "es_ES.UTF-8", want: "es"},
		{name: "empty defaults to English", want: "en"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ResolveOutputLanguage(test.flag, test.configured, test.lcAll, test.lang); got != test.want {
				t.Fatalf("ResolveOutputLanguage() = %q, want %q", got, test.want)
			}
		})
	}
}

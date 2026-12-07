package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed locales/*.json
var localeFiles embed.FS

type Locale struct {
	Code             string
	Name             string
	NativeName       string
	Direction        string
	Version          string
	PluralCategories []string
}

var registry = []Locale{
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", Version: "1.0.0", PluralCategories: []string{"one", "other"}},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", Version: "1.0.0", PluralCategories: []string{"one", "other"}},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", Version: "1.0.0", PluralCategories: []string{"one", "other"}},
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", Version: "1.0.0", PluralCategories: []string{"zero", "one", "two", "few", "many", "other"}},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", Version: "1.0.0", PluralCategories: []string{"one", "other"}},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", Version: "1.0.0", PluralCategories: []string{"one", "many", "other"}},
}

var messages = loadMessages()

var (
	placeholderPattern   = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	invalidFormatPattern = regexp.MustCompile(`%[sd]|\{[0-9]+\}`)
)

func loadMessages() map[string]map[string]any {
	loaded := make(map[string]map[string]any, len(registry))
	for _, locale := range registry {
		data, err := localeFiles.ReadFile(path.Join("locales", locale.Code+".json"))
		var document map[string]any
		if err == nil {
			err = json.Unmarshal(data, &document)
		}
		if err != nil {
			if locale.Code == "en" {
				loaded[locale.Code] = map[string]any{}
			} else {
				loaded[locale.Code] = cloneMessages(loaded["en"])
			}
			continue
		}
		loaded[locale.Code] = flatten(document)
	}
	return loaded
}

func cloneMessages(source map[string]any) map[string]any {
	clone := make(map[string]any, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func flatten(document map[string]any) map[string]any {
	result := make(map[string]any)
	var walk func(string, any)
	walk = func(prefix string, value any) {
		if children, ok := value.(map[string]any); ok {
			for key, child := range children {
				if prefix == "" && key == "meta" {
					continue
				}
				name := key
				if prefix != "" {
					name = prefix + "." + key
				}
				walk(name, child)
			}
			return
		}
		result[prefix] = value
	}
	walk("", document)
	return result
}

func Locales() []Locale {
	result := make([]Locale, len(registry))
	copy(result, registry)
	for index := range result {
		result[index].PluralCategories = append([]string(nil), registry[index].PluralCategories...)
	}
	return result
}

func Codes() []string {
	codes := make([]string, 0, len(registry))
	for _, locale := range registry {
		codes = append(codes, locale.Code)
	}
	return codes
}

func LocaleFor(code string) (Locale, bool) {
	for _, locale := range registry {
		if strings.EqualFold(locale.Code, strings.TrimSpace(code)) {
			return locale, true
		}
	}
	return Locale{}, false
}

func IsSupported(code string) bool {
	_, ok := LocaleFor(code)
	return ok
}

// ResolveOutputLanguage applies the shared binary language precedence and
// falls back to English for unsupported values.
func ResolveOutputLanguage(flagLanguage, configuredLanguage, lcAll, lang string) string {
	for index, candidate := range []string{flagLanguage, configuredLanguage, lcAll, lang} {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || strings.EqualFold(candidate, "auto") {
			continue
		}
		if index >= 2 {
			candidate = strings.SplitN(candidate, ".", 2)[0]
			candidate = strings.SplitN(candidate, "@", 2)[0]
			candidate = strings.SplitN(candidate, "_", 2)[0]
		}
		if IsSupported(candidate) {
			locale, _ := LocaleFor(candidate)
			return locale.Code
		}
		return "en"
	}
	return "en"
}

func Direction(code string) string {
	if locale, ok := LocaleFor(code); ok {
		return locale.Direction
	}
	if base, _, found := strings.Cut(strings.TrimSpace(code), "-"); found {
		if locale, ok := LocaleFor(base); ok {
			return locale.Direction
		}
	}
	return "ltr"
}

func LocaleJSON(code string) ([]byte, bool) {
	locale, ok := LocaleFor(code)
	if !ok {
		return nil, false
	}
	data, err := localeFiles.ReadFile(path.Join("locales", locale.Code+".json"))
	return data, err == nil && json.Valid(data)
}

func Translate(language, key string) string {
	if !IsSupported(language) {
		language = "en"
	}
	if value, ok := messages[language][key]; ok {
		if text, ok := value.(string); ok {
			return text
		}
	}
	if value, ok := messages["en"][key]; ok {
		if text, ok := value.(string); ok {
			return text
		}
	}
	return key
}

func TranslateFormat(language, key string, values map[string]string) string {
	message := Translate(language, key)
	for name, value := range values {
		message = strings.ReplaceAll(message, "{"+name+"}", value)
	}
	return message
}

// FormatTime formats a date and time using the locale's datetime layout and t's location.
func FormatTime(t time.Time, language string) string {
	return FormatTimeInLocation(t, language, t.Location())
}

// ResolveTimeZone selects the display zone for a request. Tor requests always
// use UTC; valid account preferences override the server's TZ setting.
func ResolveTimeZone(userTimezone string, torRequest bool, configuredServerTimezone ...string) *time.Location {
	if torRequest {
		return time.UTC
	}
	if location, err := time.LoadLocation(strings.TrimSpace(userTimezone)); err == nil && strings.TrimSpace(userTimezone) != "" {
		return location
	}
	serverTimezone := ""
	if len(configuredServerTimezone) > 0 {
		serverTimezone = strings.TrimSpace(configuredServerTimezone[0])
	}
	if serverTimezone == "" {
		serverTimezone = strings.TrimSpace(os.Getenv("TZ"))
	}
	if serverTimezone == "" {
		serverTimezone = "America/New_York"
	}
	if location, err := time.LoadLocation(serverTimezone); err == nil {
		return location
	}
	if location, err := time.LoadLocation("America/New_York"); err == nil {
		return location
	}
	return time.UTC
}

// FormatTimeForRequest formats a timestamp with the request's account and Tor
// timezone rules. The caller supplies request state from the auth middleware.
func FormatTimeForRequest(value time.Time, language, userTimezone string, torRequest bool, configuredServerTimezone ...string) string {
	return FormatTimeForRequestWithPreferences(value, language, userTimezone, torRequest, "auto", "auto", configuredServerTimezone...)
}

// FormatTimeForRequestWithPreferences formats a timestamp using the account's
// date and time display preferences while preserving request timezone rules.
func FormatTimeForRequestWithPreferences(value time.Time, language, userTimezone string, torRequest bool, dateFormat, timeFormat string, configuredServerTimezone ...string) string {
	zone := ResolveTimeZone(userTimezone, torRequest, configuredServerTimezone...)
	return formatLocalizedTimeWithPreferences(value, language, zone, "datetime", dateFormat, timeFormat)
}

// FormatDateForRequest formats a date with the request's account and Tor
// timezone rules. The caller supplies request state from the auth middleware.
func FormatDateForRequest(value time.Time, language, userTimezone string, torRequest bool, configuredServerTimezone ...string) string {
	return FormatDateForRequestWithPreferences(value, language, userTimezone, torRequest, "auto", configuredServerTimezone...)
}

// FormatDateForRequestWithPreferences formats a date using the account's date
// preference and request timezone rules.
func FormatDateForRequestWithPreferences(value time.Time, language, userTimezone string, torRequest bool, dateFormat string, configuredServerTimezone ...string) string {
	zone := ResolveTimeZone(userTimezone, torRequest, configuredServerTimezone...)
	return formatLocalizedTimeWithPreferences(value, language, zone, "date", dateFormat, "auto")
}

// FormatTimeInZone formats a date and time using the locale's datetime layout.
func FormatTimeInZone(t time.Time, language string, zone *time.Location) string {
	return formatLocalizedTime(t, language, zone, "datetime")
}

// FormatTimeInZoneWithPreferences formats a timestamp using account display
// preferences in an already resolved request timezone.
func FormatTimeInZoneWithPreferences(t time.Time, language string, zone *time.Location, dateFormat, timeFormat string) string {
	return formatLocalizedTimeWithPreferences(t, language, zone, "datetime", dateFormat, timeFormat)
}

// FormatDateInZone formats a date using the locale's date layout.
func FormatDateInZone(t time.Time, language string, zone *time.Location) string {
	return formatLocalizedTime(t, language, zone, "date")
}

// FormatDateInZoneWithPreference formats a date using an account display
// preference in an already resolved request timezone.
func FormatDateInZoneWithPreference(t time.Time, language string, zone *time.Location, dateFormat string) string {
	return formatLocalizedTimeWithPreferences(t, language, zone, "date", dateFormat, "auto")
}

// FormatTimeInLocation formats a date and time using the locale's datetime layout and location.
func FormatTimeInLocation(t time.Time, language string, location *time.Location) string {
	return formatLocalizedTime(t, language, location, "datetime")
}

// FormatDateInLocation formats a date using the locale's date layout and location.
func FormatDateInLocation(t time.Time, language string, location *time.Location) string {
	return formatLocalizedTime(t, language, location, "date")
}

func formatLocalizedTime(t time.Time, language string, location *time.Location, format string) string {
	return formatLocalizedTimeWithPreferences(t, language, location, format, "auto", "auto")
}

func formatLocalizedTimeWithPreferences(t time.Time, language string, location *time.Location, format, datePreference, timePreference string) string {
	if !IsSupported(language) {
		language = "en"
	}
	if location == nil {
		location = t.Location()
	}
	dateLayout := localizedLayout(language, "date")
	if selected := datePreferenceLayout(datePreference); selected != "" {
		dateLayout = selected
	}
	var value string
	if format == "date" {
		value = t.In(location).Format(dateLayout)
	} else {
		layout := localizedLayout(language, "datetime")
		datePartLayout, separator, timePartLayout, ok := splitDateTimeLayout(layout)
		if !ok {
			value = t.In(location).Format(layout)
		} else {
			if datePreference == "auto" || datePreference == "" {
				dateLayout = datePartLayout
			}
			if selected := timePreferenceLayout(timePreference); selected != "" {
				timePartLayout = selected
			}
			value = t.In(location).Format(dateLayout) + separator + t.In(location).Format(timePartLayout)
		}
	}
	value = strings.ReplaceAll(value, "AM", localizedFormatValue(language, "am"))
	value = strings.ReplaceAll(value, "PM", localizedFormatValue(language, "pm"))
	return localizeDigits(value, localizedFormatValue(language, "digits"))
}

func localizedLayout(language, format string) string {
	layout := Translate(language, "format."+format)
	if layout == "format."+format {
		return Translate("en", "format."+format)
	}
	return layout
}

func datePreferenceLayout(value string) string {
	switch value {
	case "YYYY-MM-DD":
		return "2006-01-02"
	case "MM/DD/YYYY":
		return "01/02/2006"
	case "DD/MM/YYYY":
		return "02/01/2006"
	default:
		return ""
	}
}

func timePreferenceLayout(value string) string {
	switch value {
	case "12h":
		return "3:04 PM"
	case "24h":
		return "15:04"
	default:
		return ""
	}
}

func splitDateTimeLayout(layout string) (string, string, string, bool) {
	markers := []string{"15:", "3:04", "03:04", "15", "3 PM", "3pm"}
	index := -1
	for _, marker := range markers {
		if found := strings.Index(layout, marker); found >= 0 && (index < 0 || found < index) {
			index = found
		}
	}
	if index <= 0 {
		return "", "", "", false
	}
	datePart := layout[:index]
	dateLayout := strings.TrimRight(datePart, " \t,;|/·")
	dateLayout = strings.TrimSuffix(dateLayout, " at")
	separator := layout[len(dateLayout):index]
	if dateLayout == "" || separator == "" {
		return "", "", "", false
	}
	return dateLayout, separator, layout[index:], true
}

func localizedFormatValue(language, field string) string {
	key := "format." + field
	value := Translate(language, key)
	if value == key {
		return Translate("en", key)
	}
	return value
}

func localizeDigits(value, digits string) string {
	localized := []rune(digits)
	if len(localized) != 10 {
		return value
	}
	result := []rune(value)
	for index, char := range result {
		if char >= '0' && char <= '9' {
			result[index] = localized[char-'0']
		}
	}
	return string(result)
}

func TranslatePlural(language, key string, count int64) string {
	if !IsSupported(language) {
		language = "en"
	}
	category := pluralCategory(language, count)
	for _, candidate := range []string{language, "en"} {
		for _, suffix := range []string{category, "other"} {
			if value, ok := messages[candidate][key+"."+suffix].(string); ok {
				return strings.ReplaceAll(value, "{count}", strconv.FormatInt(count, 10))
			}
		}
	}
	return key
}

func TranslateHTTPError(language, code string, status int) string {
	if code != "" {
		key := "errors.codes." + strings.ToLower(code)
		if message := Translate(language, key); message != key {
			return message
		}
	}
	key := "errors.request_failed"
	switch status {
	case http.StatusBadRequest:
		key = "errors.bad_request"
	case http.StatusUnauthorized:
		key = "errors.unauthorized"
	case http.StatusForbidden:
		key = "errors.forbidden"
	case http.StatusNotFound:
		key = "errors.not_found"
	case http.StatusMethodNotAllowed:
		key = "errors.method_not_allowed"
	case http.StatusConflict:
		key = "errors.conflict"
	case http.StatusRequestEntityTooLarge:
		key = "errors.payload_too_large"
	case http.StatusUnsupportedMediaType:
		key = "errors.unsupported_media_type"
	case http.StatusUnprocessableEntity:
		key = "errors.validation_failed"
	case http.StatusTooManyRequests:
		key = "errors.too_many_requests"
	case http.StatusInternalServerError:
		key = "errors.internal_server_error"
	case http.StatusBadGateway:
		key = "errors.bad_gateway"
	case http.StatusServiceUnavailable:
		key = "errors.service_unavailable"
	}
	return Translate(language, key)
}

func pluralCategory(language string, count int64) string {
	if language == "ar" {
		mod100 := count % 100
		switch {
		case count == 0:
			return "zero"
		case count == 1:
			return "one"
		case count == 2:
			return "two"
		case mod100 >= 3 && mod100 <= 10:
			return "few"
		case mod100 >= 11 && mod100 <= 99:
			return "many"
		default:
			return "other"
		}
	}
	if language == "fr" && (count == 0 || count == 1) {
		return "one"
	}
	if language == "it" && count != 0 && count%1_000_000 == 0 {
		return "many"
	}
	if count == 1 {
		return "one"
	}
	return "other"
}

func LangFromRequest(r *http.Request) string {
	return LangFromRequestWithDefault(r, "en")
}

func LangFromRequestWithDefault(r *http.Request, defaultLanguage string) string {
	if r == nil {
		return fallbackLanguage(defaultLanguage)
	}
	if requested := strings.TrimSpace(r.URL.Query().Get("lang")); requested != "" {
		if locale, ok := LocaleFor(requested); ok {
			return locale.Code
		}
		if base, _, found := strings.Cut(requested, "-"); found {
			if locale, ok := LocaleFor(base); ok {
				return locale.Code
			}
		}
		return "en"
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		requested := strings.TrimSpace(cookie.Value)
		if requested != "" {
			if locale, ok := LocaleFor(requested); ok {
				return locale.Code
			}
			return "en"
		}
	}
	if language, ok := parseAcceptLanguage(r.Header.Get("Accept-Language")); ok {
		return language
	}
	return fallbackLanguage(defaultLanguage)
}

func fallbackLanguage(language string) string {
	if locale, ok := LocaleFor(language); ok {
		return locale.Code
	}
	return "en"
}

func parseAcceptLanguage(header string) (string, bool) {
	type preference struct {
		code string
		q    float64
	}
	var preferences []preference
	for _, entry := range strings.Split(header, ",") {
		parts := strings.SplitN(strings.TrimSpace(entry), ";", 2)
		code := strings.TrimSpace(parts[0])
		quality := 1.0
		if len(parts) == 2 {
			parameter := strings.TrimSpace(parts[1])
			if strings.HasPrefix(parameter, "q=") {
				parsed, err := strconv.ParseFloat(strings.TrimPrefix(parameter, "q="), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		if code != "" && quality > 0 {
			preferences = append(preferences, preference{code: code, q: quality})
		}
	}
	sort.SliceStable(preferences, func(i, j int) bool { return preferences[i].q > preferences[j].q })
	for _, candidate := range preferences {
		if locale, ok := LocaleFor(candidate.code); ok {
			return locale.Code, true
		}
		if base, _, found := strings.Cut(candidate.code, "-"); found {
			if locale, ok := LocaleFor(base); ok {
				return locale.Code, true
			}
		}
	}
	return "", false
}

func ValidateLocales() error {
	entries, err := fs.Glob(localeFiles, "locales/*.json")
	if err != nil {
		return fmt.Errorf("list embedded locales: %w", err)
	}
	expected := make(map[string]struct{}, len(registry))
	for _, locale := range registry {
		expected[locale.Code+".json"] = struct{}{}
	}
	actual := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		actual[path.Base(entry)] = struct{}{}
	}
	if len(actual) != len(expected) {
		return fmt.Errorf("locale registry contains %d entries but %d locale files are embedded", len(expected), len(actual))
	}
	for name := range expected {
		if _, ok := actual[name]; !ok {
			return fmt.Errorf("registered locale %s is missing its embedded file", name)
		}
	}
	base := messages["en"]
	for _, locale := range registry {
		candidate := messages[locale.Code]
		data, err := localeFiles.ReadFile(path.Join("locales", locale.Code+".json"))
		if err != nil {
			return fmt.Errorf("read locale %s: %w", locale.Code, err)
		}
		var document struct {
			Meta struct {
				Language         string   `json:"language"`
				Name             string   `json:"name"`
				NativeName       string   `json:"native_name"`
				Direction        string   `json:"direction"`
				Version          string   `json:"version"`
				PluralCategories []string `json:"plural_categories"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("decode locale %s: %w", locale.Code, err)
		}
		if err := validateMessageStrings(locale.Code, candidate); err != nil {
			return err
		}
		meta := document.Meta
		if meta.Language != locale.Code || meta.Name != locale.Name || meta.NativeName != locale.NativeName || meta.Direction != locale.Direction || meta.Version != locale.Version || strings.Join(meta.PluralCategories, ",") != strings.Join(locale.PluralCategories, ",") {
			return fmt.Errorf("locale %s metadata does not match its registry entry", locale.Code)
		}
		pluralPrefixes := make(map[string]struct{})
		for key := range base {
			if prefix, ok := pluralKeyPrefix(key); ok {
				pluralPrefixes[prefix] = struct{}{}
				continue
			}
			if _, ok := candidate[key]; !ok {
				return fmt.Errorf("locale %s is missing translation key %s", locale.Code, key)
			}
		}
		for key := range candidate {
			value, ok := candidate[key].(string)
			if !ok {
				continue
			}
			if invalidFormatPattern.MatchString(value) {
				return fmt.Errorf("locale %s translation %s uses a positional format marker", locale.Code, key)
			}
			if prefix, plural := pluralKeyPrefix(key); plural {
				if _, ok := pluralPrefixes[prefix]; !ok {
					return fmt.Errorf("locale %s has plural key %s absent from en", locale.Code, key)
				}
				category := strings.TrimPrefix(key, prefix+".")
				if !contains(locale.PluralCategories, category) {
					return fmt.Errorf("locale %s has unsupported plural category %s", locale.Code, category)
				}
				english, ok := base[prefix+".other"].(string)
				if !ok || strings.Join(nonCountPlaceholders(value), ",") != strings.Join(nonCountPlaceholders(english), ",") {
					return fmt.Errorf("locale %s plural %s has different placeholders from en", locale.Code, key)
				}
				continue
			}
			if _, ok := base[key]; ok {
				if english, ok := base[key].(string); ok && strings.Join(placeholders(value), ",") != strings.Join(placeholders(english), ",") {
					return fmt.Errorf("locale %s translation %s has different placeholders from en", locale.Code, key)
				}
				continue
			}
			return fmt.Errorf("locale %s has translation key %s absent from en", locale.Code, key)
		}
		for prefix := range pluralPrefixes {
			for _, category := range locale.PluralCategories {
				if _, ok := candidate[prefix+"."+category]; !ok {
					return fmt.Errorf("locale %s is missing plural category %s for %s", locale.Code, category, prefix)
				}
			}
		}
	}
	return nil
}

func nonCountPlaceholders(value string) []string {
	result := placeholders(value)
	filtered := result[:0]
	for _, name := range result {
		if name != "count" {
			filtered = append(filtered, name)
		}
	}
	return filtered
}

func validateMessageStrings(language string, messages map[string]any) error {
	for key, value := range messages {
		text, ok := value.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return fmt.Errorf("locale %s translation %s must be a non-empty string", language, key)
		}
	}
	return nil
}

func placeholders(value string) []string {
	matches := placeholderPattern.FindAllStringSubmatch(value, -1)
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		result = append(result, match[1])
	}
	sort.Strings(result)
	return result
}

func pluralKeyPrefix(key string) (string, bool) {
	if !strings.HasPrefix(key, "plurals.") {
		return "", false
	}
	prefix, category, ok := strings.Cut(key, ".")
	if !ok {
		return "", false
	}
	_, category, _ = strings.Cut(category, ".")
	if category == "" {
		return "", false
	}
	last := strings.LastIndexByte(key, '.')
	if last <= len(prefix) {
		return "", false
	}
	return key[:last], true
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

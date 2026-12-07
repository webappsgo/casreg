package handler

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
)

type booleanRequestError struct {
	field string
	err   error
}

func (err booleanRequestError) Error() string {
	return fmt.Sprintf("invalid boolean field %q: %v", err.field, err.err)
}

func parseFormBool(r *http.Request, field string, defaultValue bool) (bool, error) {
	if err := r.ParseForm(); err != nil {
		return false, err
	}
	value, err := config.ParseBool(r.FormValue(field), defaultValue)
	if err != nil {
		return false, booleanRequestError{field: field, err: err}
	}
	return value, nil
}

type apiResponse struct {
	OK         bool        `json:"ok"`
	Data       interface{} `json:"data,omitempty"`
	Error      string      `json:"error,omitempty"`
	Message    string      `json:"message,omitempty"`
	Details    interface{} `json:"details,omitempty"`
	Pagination interface{} `json:"pagination,omitempty"`
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func writeSuccess(w http.ResponseWriter, r *http.Request, status int, data interface{}) {
	writeJSON(w, r, status, apiResponse{OK: true, Data: data})
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string, details interface{}) {
	translated := i18n.TranslateHTTPError(requestLanguage(r), code, status)
	writeJSON(w, r, status, apiResponse{OK: false, Error: code, Message: translated, Details: details})
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
}

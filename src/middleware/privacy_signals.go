package middleware

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// NonessentialCookieFilter permits only required response cookies when the
// visitor sends Sec-GPC: 1 or an opted-in Do Not Track signal.
func NonessentialCookieFilter(honorDNT ...bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dntEnabled := len(honorDNT) > 0 && honorDNT[0] && strings.TrimSpace(r.Header.Get("DNT")) == "1"
			if strings.TrimSpace(r.Header.Get("Sec-GPC")) != "1" && !dntEnabled {
				next.ServeHTTP(w, r)
				return
			}
			filter := &nonessentialCookieResponseWriter{ResponseWriter: w}
			next.ServeHTTP(filter, r)
			filter.commitHeaders()
		})
	}
}

type nonessentialCookieResponseWriter struct {
	http.ResponseWriter
	committed bool
}

func (w *nonessentialCookieResponseWriter) WriteHeader(status int) {
	if status >= http.StatusContinue && status < http.StatusOK && status != http.StatusSwitchingProtocols {
		w.filterCookies()
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.commitHeaders()
	w.ResponseWriter.WriteHeader(status)
}

func (w *nonessentialCookieResponseWriter) Write(body []byte) (int, error) {
	w.commitHeaders()
	return w.ResponseWriter.Write(body)
}

func (w *nonessentialCookieResponseWriter) Flush() {
	w.commitHeaders()
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *nonessentialCookieResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.commitHeaders()
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *nonessentialCookieResponseWriter) Push(target string, options *http.PushOptions) error {
	if pusher, ok := w.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, options)
	}
	return http.ErrNotSupported
}

func (w *nonessentialCookieResponseWriter) ReadFrom(reader io.Reader) (int64, error) {
	w.commitHeaders()
	if readerFrom, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return readerFrom.ReadFrom(reader)
	}
	return io.Copy(w.ResponseWriter, reader)
}

func (w *nonessentialCookieResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *nonessentialCookieResponseWriter) commitHeaders() {
	if w.committed {
		return
	}
	w.committed = true
	w.filterCookies()
}

func (w *nonessentialCookieResponseWriter) filterCookies() {
	values := w.Header().Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		response := &http.Response{Header: http.Header{"Set-Cookie": []string{value}}}
		cookies := response.Cookies()
		if len(cookies) != 1 {
			continue
		}
		if cookieIsDeletion(cookies[0]) || essentialCookie(cookies[0].Name) {
			kept = append(kept, value)
		}
	}
	if len(kept) == 0 {
		w.Header().Del("Set-Cookie")
		return
	}
	w.Header()[http.CanonicalHeaderKey("Set-Cookie")] = kept
}

func essentialCookie(name string) bool {
	switch name {
	case "csrf_token", UserSessionCookie, AdminSessionCookie, "owner_token", "cookie_consent", "ccpa_opt_out", "partial_session", "external_pre_auth":
		return true
	}
	return strings.HasPrefix(name, "invite_reveal_") || strings.HasPrefix(name, "cluster_token_reveal_")
}

func cookieIsDeletion(cookie *http.Cookie) bool {
	return cookie.MaxAge < 0 || !cookie.Expires.IsZero() && !cookie.Expires.After(time.Now())
}

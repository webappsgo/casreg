package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestNotificationWebSocketOriginPolicy(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}
	request := httptest.NewRequest("GET", "http://attacker.example.com/ws", nil)
	if !notificationWebSocketOriginAllowed(request, cfg, nil, true) {
		t.Fatal("rejected an API WebSocket with no Origin")
	}
	request.Header.Set("Origin", "http://attacker.example.com")
	if notificationWebSocketOriginAllowed(request, cfg, nil, true) {
		t.Fatal("accepted an API WebSocket with an untrusted Origin")
	}
	request.Header.Set("Origin", "https://registry.example.com")
	if !notificationWebSocketOriginAllowed(request, cfg, nil, true) {
		t.Fatal("rejected an API WebSocket with the configured Origin")
	}
	request.Header.Del("Origin")
	if notificationWebSocketOriginAllowed(request, cfg, nil, false) {
		t.Fatal("accepted a browser WebSocket without an Origin")
	}
}

func TestNotificationWebSocketReadIsOwnerScoped(t *testing.T) {
	db, first, second, _, _ := notificationCenterTestDB(t)
	notice := model.Notification{UserID: second.ID, Type: model.NotificationTypeSecurity, Title: "Private", Message: "Other owner"}
	if err := db.Create(&notice).Error; err != nil {
		t.Fatal(err)
	}
	if err := markNotificationRead(db, "user", first.ID, notice.ID); err == nil {
		t.Fatal("cross-owner websocket read was accepted")
	}
	var stored model.Notification
	if err := db.First(&stored, notice.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.IsRead {
		t.Fatal("cross-owner websocket read changed the notification")
	}
}

func TestUserNotificationWebSocketRejectsWrongOriginBeforeUpgrade(t *testing.T) {
	db, user, _, _, _ := notificationCenterTestDB(t)
	session := "notification-ws-session"
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(session), ExpiresAt: time.Now().Add(time.Hour).UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/notifications/ws", nil)
	request.Host = "app.example.com"
	request.Header.Set("Origin", "https://attacker.example.com")
	request.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: session})
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserNotificationWebSocket(db, false).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("wrong origin status=%d", response.Code)
	}
	if response.Header().Get("Upgrade") == "websocket" {
		t.Fatal("wrong-origin request upgraded")
	}
}

func TestNotificationWebSocketUnreadCountIsOwnerScoped(t *testing.T) {
	db, first, second, firstAdmin, secondAdmin := notificationCenterTestDB(t)
	for _, notice := range []model.Notification{{UserID: first.ID, Type: model.NotificationTypeSecurity, Title: "A", Message: "A"}, {UserID: second.ID, Type: model.NotificationTypeSecurity, Title: "B", Message: "B"}} {
		if err := db.Create(&notice).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, notice := range []model.AdminNotification{{AdminID: firstAdmin.ID, Type: model.NotificationTypeOperational, Title: "C", Message: "C"}, {AdminID: secondAdmin.ID, Type: model.NotificationTypeOperational, Title: "D", Message: "D"}} {
		if err := db.Create(&notice).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, owner := range []struct {
		kind string
		id   uint
	}{{"user", first.ID}, {"admin", firstAdmin.ID}} {
		count, err := notificationUnreadCount(db, owner.kind, owner.id)
		if err != nil || count != 1 {
			t.Fatalf("owner %s count=%d err=%v", owner.kind, count, err)
		}
	}
}

func TestNotificationCreationPublishesToExactOwner(t *testing.T) {
	db, user, _, firstAdmin, secondAdmin := notificationCenterTestDB(t)
	events, unsubscribe := model.SubscribeNotificationEvents()
	defer unsubscribe()
	if err := model.CreateUserNotification(db, user.ID, model.NotificationTypeSystem, "User event", "Body", model.NotificationSeverityInfo); err != nil {
		t.Fatal(err)
	}
	userEvent := <-events
	if userEvent.OwnerType != "user" || userEvent.OwnerID != user.ID || userEvent.Kind != "notification" || userEvent.Title != "User event" {
		t.Fatalf("unexpected user event: %+v", userEvent)
	}
	if err := model.CreateSystemAdminNotification(db, model.AdminNotification{Type: model.NotificationTypeOperational, Title: "Admin event", Message: "Body", Severity: model.NotificationSeverityInfo}); err != nil {
		t.Fatal(err)
	}
	seen := map[uint]bool{}
	for index := 0; index < 2; index++ {
		event := <-events
		if event.OwnerType != "admin" || event.Kind != "notification" || event.Title != "Admin event" {
			t.Fatalf("unexpected admin event: %+v", event)
		}
		seen[event.OwnerID] = true
	}
	if !seen[firstAdmin.ID] || !seen[secondAdmin.ID] {
		t.Fatalf("admin notifications were not owner-scoped: %v", seen)
	}
}

func TestNotificationWebSocketFrameEOFAndShape(t *testing.T) {
	for _, raw := range []string{`{"type":"pong"}`, `{"type":"read","id":1}`} {
		decoder := json.NewDecoder(strings.NewReader(raw))
		var input notificationWSInput
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			t.Fatal(err)
		}
		if err := ensureJSONEOF(decoder); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{`{"type":"pong"}{}`, `{"type":"bogus","x":1}`} {
		decoder := json.NewDecoder(strings.NewReader(raw))
		var input notificationWSInput
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err == nil && ensureJSONEOF(decoder) == nil {
			t.Fatalf("accepted malformed frame %s", raw)
		}
	}
}

func TestNotificationWebSocketProductionTimingDefaults(t *testing.T) {
	if notificationWSPingInterval != 25*time.Second || notificationWSPongTimeout != 60*time.Second {
		t.Fatalf("unexpected ping/pong defaults: %s/%s", notificationWSPingInterval, notificationWSPongTimeout)
	}
	if notificationWSFrameLimit != 64<<10 {
		t.Fatalf("unexpected frame limit: %d", notificationWSFrameLimit)
	}
}

func TestNotificationWebSocketEvictsOldestAtSixConnections(t *testing.T) {
	db, _, _, _, _ := notificationCenterTestDB(t)
	cfg := &config.Config{}
	server := notificationWSTestServer(func(w http.ResponseWriter, r *http.Request) {
		serveNotificationWebSocket(db, w, r, "user", 700, false, cfg)
	})
	defer server.Close()
	cfg.Server.PublicOrigin = server.URL
	dialer, headers := notificationWSTestDialer(server.URL)
	connections := make([]*websocket.Conn, 0, 6)
	defer func() {
		for _, conn := range connections {
			_ = conn.Close()
		}
	}()
	for index := 0; index < 6; index++ {
		conn, response, err := dialer.Dial(notificationWSURL(server.URL)+"/users/notifications/ws", headers)
		if err != nil {
			if response != nil {
				t.Fatalf("connection %d failed: status %d: %v", index+1, response.StatusCode, err)
			}
			t.Fatalf("connection %d failed: %v", index+1, err)
		}
		connections = append(connections, conn)
		var initial notificationWSFrame
		if err := conn.ReadJSON(&initial); err != nil || initial.Type != "unread_count" {
			t.Fatalf("connection %d initial frame=%+v err=%v", index+1, initial, err)
		}
	}
	_, _, err := connections[0].ReadMessage()
	closeError, ok := err.(*websocket.CloseError)
	if !ok || closeError.Code != websocket.CloseTryAgainLater {
		t.Fatalf("oldest connection close=%v, want 1013", err)
	}
}

func TestNotificationWebSocketRejectsOversizedFrame(t *testing.T) {
	db, _, _, _, _ := notificationCenterTestDB(t)
	cfg := &config.Config{}
	server := notificationWSTestServer(func(w http.ResponseWriter, r *http.Request) {
		serveNotificationWebSocket(db, w, r, "user", 701, false, cfg)
	})
	defer server.Close()
	cfg.Server.PublicOrigin = server.URL
	dialer, headers := notificationWSTestDialer(server.URL)
	conn, _, err := dialer.Dial(notificationWSURL(server.URL)+"/users/notifications/ws", headers)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var initial notificationWSFrame
	if err := conn.ReadJSON(&initial); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("x", notificationWSFrameLimit+1))); err != nil {
		t.Fatal(err)
	}
	_, _, err = conn.ReadMessage()
	closeError, ok := err.(*websocket.CloseError)
	if !ok || closeError.Code != websocket.CloseMessageTooBig {
		t.Fatalf("oversized frame close=%v, want 1009", err)
	}
}

func TestNotificationWebSocketClosesMalformedClientFrame(t *testing.T) {
	db, _, _, _, _ := notificationCenterTestDB(t)
	cfg := &config.Config{}
	server := notificationWSTestServer(func(w http.ResponseWriter, r *http.Request) {
		serveNotificationWebSocket(db, w, r, "user", 703, false, cfg)
	})
	defer server.Close()
	cfg.Server.PublicOrigin = server.URL
	dialer, headers := notificationWSTestDialer(server.URL)
	conn, _, err := dialer.Dial(notificationWSURL(server.URL)+"/users/notifications/ws", headers)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var initial notificationWSFrame
	if err := conn.ReadJSON(&initial); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"unknown"}`)); err != nil {
		t.Fatal(err)
	}
	_, _, err = conn.ReadMessage()
	closeError, ok := err.(*websocket.CloseError)
	if !ok || closeError.Code != websocket.ClosePolicyViolation {
		t.Fatalf("malformed frame close=%v, want 1008", err)
	}
}

func TestNotificationWebSocketPongTimeout(t *testing.T) {
	oldPing, oldTimeout, oldCheck := notificationWSPingInterval, notificationWSPongTimeout, notificationWSPongCheckInterval
	notificationWSPingInterval, notificationWSPongTimeout, notificationWSPongCheckInterval = 15*time.Millisecond, 75*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() {
		notificationWSPingInterval, notificationWSPongTimeout, notificationWSPongCheckInterval = oldPing, oldTimeout, oldCheck
	})
	db, _, _, _, _ := notificationCenterTestDB(t)
	cfg := &config.Config{}
	server := notificationWSTestServer(func(w http.ResponseWriter, r *http.Request) {
		serveNotificationWebSocket(db, w, r, "user", 702, false, cfg)
	})
	defer server.Close()
	cfg.Server.PublicOrigin = server.URL
	dialer, headers := notificationWSTestDialer(server.URL)
	conn, _, err := dialer.Dial(notificationWSURL(server.URL)+"/users/notifications/ws", headers)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, payload, readErr := conn.ReadMessage()
		if readErr != nil {
			closeError, ok := readErr.(*websocket.CloseError)
			if !ok || closeError.Code != websocket.CloseGoingAway {
				t.Fatalf("pong timeout close=%v, want 1001", readErr)
			}
			return
		}
		var frame notificationWSFrame
		if json.Unmarshal(payload, &frame) == nil && frame.Type != "ping" && frame.Type != "unread_count" {
			t.Fatalf("unexpected frame: %+v", frame)
		}
	}
	t.Fatal("connection remained open after pong timeout")
}

func TestUserNotificationWebSocketAPIRequiresBearerAndCookieRouteRequiresSession(t *testing.T) {
	db, user, _, _, _ := notificationCenterTestDB(t)
	cfg := &config.Config{}
	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		UserNotificationWebSocket(db, true, cfg).ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.UserContextKey, &user)))
	})
	server := httptest.NewServer(apiHandler)
	defer server.Close()
	cfg.Server.PublicOrigin = server.URL
	dialer, headers := notificationWSTestDialer(server.URL)
	if _, response, err := dialer.Dial(notificationWSURL(server.URL)+"/api/v1/users/notifications/ws", headers); err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing Bearer was not rejected: response=%v err=%v", response, err)
	}
	headers.Set("Authorization", "Bearer usr_test-token")
	apiConn, response, err := dialer.Dial(notificationWSURL(server.URL)+"/api/v1/users/notifications/ws", headers)
	if err != nil {
		if response != nil {
			t.Fatalf("Bearer handshake status=%d: %v", response.StatusCode, err)
		}
		t.Fatal(err)
	}
	var initial notificationWSFrame
	if err := apiConn.ReadJSON(&initial); err != nil || initial.Type != "unread_count" {
		t.Fatalf("API initial frame=%+v err=%v", initial, err)
	}
	_ = apiConn.Close()

	webRequest := httptest.NewRequest(http.MethodGet, "/users/notifications/ws", nil)
	webRequest = webRequest.WithContext(context.WithValue(webRequest.Context(), middleware.UserContextKey, &user))
	webResponse := httptest.NewRecorder()
	UserNotificationWebSocket(db, false).ServeHTTP(webResponse, webRequest)
	if webResponse.Code != http.StatusUnauthorized {
		t.Fatalf("cookie route without session status=%d", webResponse.Code)
	}
}

func notificationWSTestServer(handler http.HandlerFunc) *httptest.Server {
	return httptest.NewServer(handler)
}

func notificationWSTestDialer(serverURL string) (*websocket.Dialer, http.Header) {
	base := "http" + strings.TrimPrefix(serverURL, "http")
	return &websocket.Dialer{HandshakeTimeout: time.Second}, http.Header{"Origin": []string{base}}
}

func notificationWSURL(serverURL string) string {
	return "ws" + strings.TrimPrefix(serverURL, "http")
}

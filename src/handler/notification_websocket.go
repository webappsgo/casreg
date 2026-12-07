package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const notificationWSFrameLimit = 64 << 10

var notificationWSPingInterval = 25 * time.Second
var notificationWSPongTimeout = 60 * time.Second
var notificationWSPongCheckInterval = time.Second

type notificationWSClient struct {
	conn      *websocket.Conn
	ownerType string
	ownerID   uint
	writeMu   sync.Mutex
	added     time.Time
}

var notificationWSClients = struct {
	sync.Mutex
	owners map[string][]*notificationWSClient
}{owners: make(map[string][]*notificationWSClient)}

var notificationWSUpgrader = websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096}
var notificationWSAPIUpgrader = websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096}

type notificationWSFrame struct {
	Type      string    `json:"type"`
	ID        uint      `json:"id,omitempty"`
	Level     string    `json:"level,omitempty"`
	Title     string    `json:"title,omitempty"`
	Body      string    `json:"body,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	Count     int64     `json:"count,omitempty"`
}

type notificationWSInput struct {
	Type string `json:"type"`
	ID   uint   `json:"id,omitempty"`
}

func UserNotificationWebSocket(db *gorm.DB, api bool, configs ...*config.Config) http.HandlerFunc {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		if api {
			parts := strings.Fields(r.Header.Get("Authorization"))
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], "usr_") {
				http.Error(w, "Bearer authentication required", http.StatusUnauthorized)
				return
			}
		} else if !hasUserBrowserSession(db, r, user.ID) {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		if !notificationWebSocketOriginAllowed(r, cfg, db, api) {
			http.Error(w, "Origin is not allowed", http.StatusForbidden)
			return
		}
		serveNotificationWebSocket(db, w, r, "user", user.ID, api, cfg)
	}
}

func AdminNotificationWebSocket(db *gorm.DB, api bool, configs ...*config.Config) http.HandlerFunc {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			http.Error(w, "Administrator identity does not match the URL", http.StatusForbidden)
			return
		}
		if api {
			parts := strings.Fields(r.Header.Get("Authorization"))
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], "adm_") {
				http.Error(w, "Bearer authentication required", http.StatusUnauthorized)
				return
			}
		} else if !hasAdminBrowserSession(db, r, admin.ID) {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		if !notificationWebSocketOriginAllowed(r, cfg, db, api) {
			http.Error(w, "Origin is not allowed", http.StatusForbidden)
			return
		}
		serveNotificationWebSocket(db, w, r, "admin", admin.ID, api, cfg)
	}
}

func serveNotificationWebSocket(db *gorm.DB, w http.ResponseWriter, r *http.Request, ownerType string, ownerID uint, api bool, configs ...*config.Config) {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	if !websocket.IsWebSocketUpgrade(r) {
		http.Error(w, "WebSocket upgrade required", http.StatusUpgradeRequired)
		return
	}
	upgrader := notificationWSUpgrader
	if api {
		upgrader = notificationWSAPIUpgrader
		upgrader.CheckOrigin = func(request *http.Request) bool {
			return strings.TrimSpace(request.Header.Get("Origin")) == "" || middleware.IsOwnOriginRequest(request, cfg, db)
		}
	} else {
		upgrader.CheckOrigin = func(request *http.Request) bool { return middleware.IsOwnOriginRequest(request, cfg, db) }
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := &notificationWSClient{conn: conn, ownerType: ownerType, ownerID: ownerID, added: time.Now()}
	registerNotificationWS(client)
	defer func() { unregisterNotificationWS(client); _ = conn.Close() }()
	conn.SetReadLimit(notificationWSFrameLimit)
	lastPong := time.Now()
	reads := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		for {
			opcode, payload, err := conn.ReadMessage()
			if err != nil {
				readErr <- err
				return
			}
			if opcode != websocket.TextMessage {
				readErr <- errNotificationWSFrame
				return
			}
			select {
			case reads <- payload:
			case <-r.Context().Done():
				return
			}
		}
	}()
	events, unsubscribe := model.SubscribeNotificationEvents()
	defer unsubscribe()
	count, err := notificationUnreadCount(db, ownerType, ownerID)
	if err != nil || writeNotificationWS(client, notificationWSFrame{Type: "unread_count", Count: count}) != nil {
		return
	}
	ping := time.NewTicker(notificationWSPingInterval)
	defer ping.Stop()
	pongTimeout := time.NewTicker(notificationWSPongCheckInterval)
	defer pongTimeout.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case err := <-readErr:
			if err == errNotificationWSFrame {
				closeNotificationWS(client, websocket.ClosePolicyViolation, "text JSON frames required")
			}
			return
		case payload := <-reads:
			var input notificationWSInput
			decoder := json.NewDecoder(bytes.NewReader(payload))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&input) != nil || ensureJSONEOF(decoder) != nil {
				closeNotificationWS(client, websocket.ClosePolicyViolation, "malformed frame")
				return
			}
			switch input.Type {
			case "pong":
				lastPong = time.Now()
			case "read":
				if input.ID == 0 || markNotificationRead(db, ownerType, ownerID, input.ID) != nil {
					closeNotificationWS(client, websocket.ClosePolicyViolation, "invalid notification read")
					return
				}
				model.PublishNotificationStateChanged(ownerType, ownerID)
				count, err = notificationUnreadCount(db, ownerType, ownerID)
				if err != nil || writeNotificationWS(client, notificationWSFrame{Type: "unread_count", Count: count}) != nil {
					return
				}
			case "read_all":
				if markAllNotificationsRead(db, ownerType, ownerID) != nil {
					closeNotificationWS(client, websocket.ClosePolicyViolation, "notification update rejected")
					return
				}
				model.PublishNotificationStateChanged(ownerType, ownerID)
				count, err = notificationUnreadCount(db, ownerType, ownerID)
				if err != nil || writeNotificationWS(client, notificationWSFrame{Type: "unread_count", Count: count}) != nil {
					return
				}
			default:
				closeNotificationWS(client, websocket.ClosePolicyViolation, "unknown frame type")
				return
			}
		case event := <-events:
			if event.OwnerType != ownerType || event.OwnerID != ownerID {
				continue
			}
			if event.Kind == "notification" && writeNotificationWS(client, notificationWSFrame{Type: "notification", ID: event.ID, Level: event.Level, Title: event.Title, Body: event.Body, CreatedAt: event.CreatedAt.UTC()}) != nil {
				return
			}
			count, err = notificationUnreadCount(db, ownerType, ownerID)
			if err != nil || writeNotificationWS(client, notificationWSFrame{Type: "unread_count", Count: count}) != nil {
				return
			}
		case <-ping.C:
			if writeNotificationWS(client, notificationWSFrame{Type: "ping"}) != nil {
				return
			}
		case <-pongTimeout.C:
			if time.Since(lastPong) >= notificationWSPongTimeout {
				closeNotificationWS(client, websocket.CloseGoingAway, "pong timeout")
				return
			}
		}
	}
}

func notificationWebSocketOriginAllowed(r *http.Request, cfg *config.Config, db *gorm.DB, api bool) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if api && origin == "" {
		return true
	}
	if origin == "" {
		return false
	}
	return middleware.IsOwnOrigin(r, cfg, db, origin)
}

var errNotificationWSFrame = errors.New("notification websocket requires text frames")

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func registerNotificationWS(client *notificationWSClient) {
	key := client.ownerType + ":" + strconv.FormatUint(uint64(client.ownerID), 10)
	notificationWSClients.Lock()
	clients := notificationWSClients.owners[key]
	clients = append(clients, client)
	var evicted *notificationWSClient
	if len(clients) > 5 {
		evicted = clients[0]
		clients = clients[1:]
	}
	notificationWSClients.owners[key] = clients
	notificationWSClients.Unlock()
	if evicted != nil {
		closeNotificationWS(evicted, websocket.CloseTryAgainLater, "connection limit reached")
	}
}

func unregisterNotificationWS(client *notificationWSClient) {
	key := client.ownerType + ":" + strconv.FormatUint(uint64(client.ownerID), 10)
	notificationWSClients.Lock()
	clients := notificationWSClients.owners[key]
	for i, current := range clients {
		if current == client {
			clients = append(clients[:i], clients[i+1:]...)
			break
		}
	}
	if len(clients) == 0 {
		delete(notificationWSClients.owners, key)
	} else {
		notificationWSClients.owners[key] = clients
	}
	notificationWSClients.Unlock()
}

func closeNotificationWS(client *notificationWSClient, code int, reason string) {
	_ = client.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	_ = client.conn.Close()
}
func writeNotificationWS(client *notificationWSClient, frame notificationWSFrame) error {
	client.writeMu.Lock()
	defer client.writeMu.Unlock()
	_ = client.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return client.conn.WriteJSON(frame)
}

func notificationUnreadCount(db *gorm.DB, ownerType string, ownerID uint) (int64, error) {
	var count int64
	now := time.Now().UTC()
	if ownerType == "user" {
		err := db.Model(&model.Notification{}).Where("user_id = ? AND is_read = ? AND (expires_at IS NULL OR expires_at > ?)", ownerID, false, now).Count(&count).Error
		return count, err
	}
	err := db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ? AND (expires_at IS NULL OR expires_at > ?)", ownerID, false, now).Count(&count).Error
	return count, err
}

func markNotificationRead(db *gorm.DB, ownerType string, ownerID, id uint) error {
	query := db.Model(&model.Notification{}).Where("id = ? AND user_id = ?", id, ownerID)
	if ownerType == "admin" {
		query = db.Model(&model.AdminNotification{}).Where("id = ? AND admin_id = ?", id, ownerID)
	}
	result := query.Updates(map[string]any{"is_read": true, "read_at": time.Now().UTC()})
	return notificationRowsError(result)
}

func markAllNotificationsRead(db *gorm.DB, ownerType string, ownerID uint) error {
	if ownerType == "user" {
		return model.MarkAllAsRead(db, ownerID)
	}
	return db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ?", ownerID, false).Updates(map[string]any{"is_read": true, "read_at": time.Now().UTC()}).Error
}

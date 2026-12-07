package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const maxSupportWSMessage = 64 << 10

type supportWSClient struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
}

var supportWSHub = struct {
	sync.Mutex
	clients map[uint]map[*supportWSClient]struct{}
}{clients: make(map[uint]map[*supportWSClient]struct{})}

type supportWSEvent struct {
	Type      string    `json:"type"`
	UserID    uint      `json:"user_id,omitempty"`
	Message   string    `json:"message,omitempty"`
	Body      string    `json:"body,omitempty"`
	MessageID uint      `json:"message_id,omitempty"`
	At        time.Time `json:"at,omitempty"`
}

var supportWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     sameSupportWebSocketOrigin,
}

func sameSupportWebSocketOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	return middleware.IsOwnOrigin(r, nil, nil, origin)
}

func serveSupportWebSocket(cfg *config.Config, db *gorm.DB, w http.ResponseWriter, r *http.Request, session model.SupportChatSession, user *model.User) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !headerTokenContains(r.Header.Get("Connection"), "upgrade") || r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "WebSocket upgrade required", http.StatusUpgradeRequired)
		return
	}
	upgrader := supportWSUpgrader
	upgrader.CheckOrigin = func(request *http.Request) bool {
		return middleware.IsOwnOriginRequest(request, cfg, db)
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := &supportWSClient{conn: conn}
	if !registerSupportWS(session.ID, client) {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "session has reached its connection limit"), time.Now().Add(time.Second))
		_ = conn.Close()
		return
	}
	defer func() {
		unregisterSupportWS(session.ID, client)
		_ = conn.Close()
	}()
	conn.SetReadLimit(maxSupportWSMessage)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(15 * time.Second)) })
	if err := client.writeJSON(map[string]any{"type": "connected", "session_id": session.ID, "agent_id": session.AgentID}); err != nil {
		return
	}
	var history []model.SupportChatMessage
	if db.Where("session_id = ?", session.ID).Order("id ASC").Limit(100).Find(&history).Error == nil {
		for _, message := range history {
			if err := client.writeJSON(supportWSEvent{Type: "message", UserID: message.UserID, Body: message.Body, MessageID: message.ID, At: message.CreatedAt}); err != nil {
				return
			}
		}
	}
	broadcastSupportWS(session.ID, client, supportWSEvent{Type: "presence", UserID: user.ID, Message: "connected", At: time.Now().UTC()})
	timeoutMinutes := 15
	if cfg != nil && cfg.Support.ChatTimeoutMin > 0 {
		timeoutMinutes = cfg.Support.ChatTimeoutMin
	}
	timeout := time.Duration(timeoutMinutes) * time.Minute
	warnAfter := timeout * 2 / 3
	lastActivity := session.LastMessageAt
	warned := time.Since(lastActivity) >= warnAfter
	for {
		opcode, payload, err := conn.ReadMessage()
		if err != nil {
			var networkError interface{ Timeout() bool }
			if errors.As(err, &networkError) && networkError.Timeout() {
				inactive := time.Since(lastActivity)
				if inactive >= timeout {
					_ = model.ProcessSupportChatTimeouts(db, time.Now().UTC(), timeoutMinutes)
					_ = client.writeJSON(map[string]string{"type": "ended", "reason": "inactivity"})
					_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "inactivity"), time.Now().Add(time.Second))
					return
				}
				if inactive >= warnAfter && !warned {
					broadcastSupportWS(session.ID, nil, supportWSEvent{Type: "timeout_warning", Message: "This chat will end after the configured inactivity limit.", At: time.Now().UTC()})
					warned = true
				}
				_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
				continue
			}
			return
		}
		if opcode != websocket.TextMessage {
			if opcode == websocket.CloseMessage {
				return
			}
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseUnsupportedData, "text messages are required"), time.Now().Add(time.Second))
			return
		}
		var event supportWSEvent
		if json.Unmarshal(payload, &event) != nil {
			_ = client.writeJSON(map[string]string{"type": "error", "message": "Invalid event"})
			continue
		}
		switch event.Type {
		case "message":
			body := strings.TrimSpace(event.Body)
			if body == "" || len(body) > 20000 {
				_ = client.writeJSON(map[string]string{"type": "error", "message": "Message must contain 1 to 20,000 characters"})
				continue
			}
			if cfg != nil && cfg.Support.RateLimit.UserChatMessages > 0 && supportRateLimited(cfg, r, "support-chat-messages", cfg.Support.RateLimit.UserChatMessages, time.Minute) {
				_ = client.writeJSON(map[string]string{"type": "error", "message": "Chat message rate limit exceeded"})
				continue
			}
			message, err := persistSupportWebSocketMessage(db, session.ID, user.ID, body)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				_ = client.writeJSON(map[string]string{"type": "error", "message": "Chat session is closed or access has changed"})
				_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "session access changed"), time.Now().Add(time.Second))
				return
			}
			if err != nil {
				_ = client.writeJSON(map[string]string{"type": "error", "message": "Unable to save message"})
				continue
			}
			lastActivity = time.Now().UTC()
			warned = false
			broadcastSupportWS(session.ID, nil, supportWSEvent{Type: "message", UserID: user.ID, Body: body, MessageID: message.ID, At: message.CreatedAt})
		case "typing", "read":
			if !supportWebSocketParticipant(db, session.ID, user.ID) {
				_ = client.writeJSON(map[string]string{"type": "error", "message": "Chat session is closed or access has changed"})
				return
			}
			event.UserID = user.ID
			event.At = time.Now().UTC()
			broadcastSupportWS(session.ID, client, event)
		default:
			_ = client.writeJSON(map[string]string{"type": "error", "message": "Unsupported chat event"})
		}
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	}
}

func persistSupportWebSocketMessage(db *gorm.DB, sessionID, userID uint, body string) (model.SupportChatMessage, error) {
	var message model.SupportChatMessage
	err := db.Transaction(func(tx *gorm.DB) error {
		var session model.SupportChatSession
		if err := tx.Where("id = ? AND status = ?", sessionID, "open").First(&session).Error; err != nil {
			return gorm.ErrRecordNotFound
		}
		var user model.User
		if err := tx.First(&user, userID).Error; err != nil {
			return gorm.ErrRecordNotFound
		}
		allowed := session.UserID == user.ID
		if !allowed && user.IsAdmin() {
			allowed = true
		}
		if !allowed && user.IsSupport() && session.AgentID != nil && *session.AgentID == user.ID {
			var profile model.SupportAgentProfile
			allowed = tx.Where("user_id = ? AND support_mode = ?", user.ID, true).First(&profile).Error == nil
		}
		if !allowed {
			return gorm.ErrRecordNotFound
		}
		message = model.SupportChatMessage{SessionID: session.ID, UserID: user.ID, Body: body}
		if err := tx.Create(&message).Error; err != nil {
			return err
		}
		query := tx.Model(&model.SupportChatSession{}).Where("id = ? AND status = ?", session.ID, "open")
		if session.UserID == user.ID {
			query = query.Where("user_id = ?", user.ID)
		} else if !user.IsAdmin() {
			query = query.Where("agent_id = ?", user.ID)
		}
		result := query.Update("last_message_at", time.Now().UTC())
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return nil
	})
	return message, err
}

func supportWebSocketParticipant(db *gorm.DB, sessionID, userID uint) bool {
	var session model.SupportChatSession
	if db.Where("id = ? AND status = ?", sessionID, "open").First(&session).Error != nil {
		return false
	}
	var user model.User
	if db.First(&user, userID).Error != nil {
		return false
	}
	if session.UserID == user.ID || user.IsAdmin() {
		return true
	}
	if !user.IsSupport() || session.AgentID == nil || *session.AgentID != user.ID {
		return false
	}
	var profile model.SupportAgentProfile
	return db.Where("user_id = ? AND support_mode = ?", user.ID, true).First(&profile).Error == nil
}

func registerSupportWS(sessionID uint, client *supportWSClient) bool {
	supportWSHub.Lock()
	defer supportWSHub.Unlock()
	if supportWSHub.clients[sessionID] == nil {
		supportWSHub.clients[sessionID] = make(map[*supportWSClient]struct{})
	}
	if len(supportWSHub.clients[sessionID]) >= 8 {
		return false
	}
	supportWSHub.clients[sessionID][client] = struct{}{}
	return true
}

func unregisterSupportWS(sessionID uint, client *supportWSClient) {
	supportWSHub.Lock()
	defer supportWSHub.Unlock()
	delete(supportWSHub.clients[sessionID], client)
	if len(supportWSHub.clients[sessionID]) == 0 {
		delete(supportWSHub.clients, sessionID)
	}
}

func broadcastSupportWS(sessionID uint, exclude *supportWSClient, event supportWSEvent) {
	supportWSHub.Lock()
	clients := make([]*supportWSClient, 0, len(supportWSHub.clients[sessionID]))
	for client := range supportWSHub.clients[sessionID] {
		if client != exclude {
			clients = append(clients, client)
		}
	}
	supportWSHub.Unlock()
	for _, client := range clients {
		_ = client.writeJSON(event)
	}
}

func (client *supportWSClient) writeJSON(value any) error {
	client.writeMu.Lock()
	defer client.writeMu.Unlock()
	_ = client.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return client.conn.WriteJSON(value)
}

func headerTokenContains(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

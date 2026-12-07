package handler

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	clusterInstanceOnce sync.Once
	clusterInstanceID   string
	clusterInstanceErr  error
)

// ClusterAPIKeyAPI sets or removes the global cluster automation credential.
func ClusterAPIKeyAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_UNAVAILABLE", "Cluster services are unavailable", nil)
			return
		}
		switch action {
		case "set":
			if r.Method != http.MethodPut {
				methodNotAllowed(w, r, "PUT")
				return
			}
			setClusterAPIKey(w, r, db, admin)
		case "remove":
			if r.Method != http.MethodDelete {
				methodNotAllowed(w, r, "DELETE")
				return
			}
			input, err := decodeClusterAPIKeyChange(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Cluster API key request is invalid", nil)
				return
			}
			if err := applyClusterAPIKeyChange(db, r, admin, "remove", input); err != nil {
				writeClusterAPIKeyChangeError(w, r, err)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]bool{"configured": false})
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Cluster API key operation not found", nil)
		}
	}
}

type clusterAPIKeyChangeRequest struct {
	Key             string `json:"key,omitempty"`
	CurrentPassword string `json:"current_password"`
	ConfirmPassword string `json:"confirm_password,omitempty"`
	Confirm         string `json:"confirm"`
	Reason          string `json:"reason"`
	TOTPCode        string `json:"totp_code,omitempty"`
	RecoveryKey     string `json:"recovery_key,omitempty"`
}

func decodeClusterAPIKeyChange(w http.ResponseWriter, r *http.Request) (clusterAPIKeyChangeRequest, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input clusterAPIKeyChangeRequest
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		return input, errors.New("invalid JSON")
	}
	return input, nil
}

var (
	errClusterAPIKeyInvalidConfirmation  = errors.New("cluster API key confirmation is invalid")
	errClusterAPIKeyInvalidReason        = errors.New("cluster API key reason is invalid")
	errClusterAPIKeyInvalidKey           = errors.New("cluster API key format is invalid")
	errClusterAPIKeyReauthentication     = errors.New("cluster API key reauthentication failed")
	errClusterAPIKeySecondFactor         = errors.New("cluster API key second factor failed")
	errClusterAPIKeyPasswordConfirmation = errors.New("cluster API key password confirmation failed")
)

func applyClusterAPIKeyChange(db *gorm.DB, r *http.Request, admin *model.ServerAdmin, action string, input clusterAPIKeyChangeRequest) error {
	if admin == nil || db == nil {
		return errors.New("cluster services are unavailable")
	}
	confirmation := "SET CLUSTER API KEY"
	event := "cluster.api_key_set"
	description := "Cluster API key set or replaced"
	if action == "remove" {
		confirmation = "REMOVE CLUSTER API KEY"
		event = "cluster.api_key_removed"
		description = "Cluster API key removed"
	} else if action != "set" {
		return errors.New("cluster API key action is invalid")
	}
	if input.Confirm != confirmation {
		return errClusterAPIKeyInvalidConfirmation
	}
	if input.ConfirmPassword != "" && input.ConfirmPassword != input.CurrentPassword {
		return errClusterAPIKeyPasswordConfirmation
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if !utf8.ValidString(input.Reason) || utf8.RuneCountInString(input.Reason) < 10 || utf8.RuneCountInString(input.Reason) > 500 {
		return errClusterAPIKeyInvalidReason
	}
	if len(input.CurrentPassword) == 0 || len(input.CurrentPassword) > 1024 || len(input.TOTPCode) > 64 || len(input.RecoveryKey) > 128 {
		return errClusterAPIKeyReauthentication
	}
	if action == "set" && !validClusterAPIKey(input.Key) {
		return errClusterAPIKeyInvalidKey
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		var current model.ServerAdmin
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, admin.ID).Error; err != nil || !current.IsActive || current.CheckPassword(input.CurrentPassword) != nil {
			return errClusterAPIKeyReauthentication
		}
		if !validAdminStorageSecondFactor(tx, current.ID, strings.TrimSpace(input.TOTPCode), strings.TrimSpace(input.RecoveryKey)) {
			return errClusterAPIKeySecondFactor
		}
		if action == "set" {
			if err := model.SetClusterAPIKeyHash(tx, model.HashToken(input.Key)); err != nil {
				return err
			}
		} else if err := model.RemoveClusterAPIKeyHash(tx); err != nil {
			return err
		}
		actorKind := middleware.GetServerAdminActorKind(r.Context())
		actorID := current.ID
		if actorKind == "cluster_api_key" {
			actorID = 0
		}
		audit := model.AuditLog{
			ActorKind: actorKind, ActorID: actorID, Action: event,
			EntityType: "system", EntityName: "cluster.api_key",
			Description: description + "; reason: " + input.Reason,
			IPAddress:   middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path,
			Severity: model.AuditSeverityWarning, Category: model.AuditCategorySecurity,
		}
		return tx.Create(&audit).Error
	})
	return err
}

func writeClusterAPIKeyChangeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errClusterAPIKeyInvalidConfirmation), errors.Is(err, errClusterAPIKeyInvalidReason), errors.Is(err, errClusterAPIKeyInvalidKey), errors.Is(err, errClusterAPIKeyPasswordConfirmation):
		message := "Cluster API key confirmation or request details are invalid"
		if errors.Is(err, errClusterAPIKeyInvalidKey) {
			message = "Cluster API key must be 64 to 512 printable ASCII characters without spaces"
		}
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", message, nil)
	case errors.Is(err, errClusterAPIKeyReauthentication), errors.Is(err, errClusterAPIKeySecondFactor):
		writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh administrator authentication is required", nil)
	default:
		writeError(w, r, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Cluster API key could not be changed", nil)
	}
}

func setClusterAPIKey(w http.ResponseWriter, r *http.Request, db *gorm.DB, admin *model.ServerAdmin) {
	input, err := decodeClusterAPIKeyChange(w, r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Cluster API key request is invalid", nil)
		return
	}
	if err := applyClusterAPIKeyChange(db, r, admin, "set", input); err != nil {
		writeClusterAPIKeyChangeError(w, r, err)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]bool{"configured": true})
}

func validClusterAPIKey(key string) bool {
	if len(key) < 64 || len(key) > 512 {
		return false
	}
	for _, value := range []byte(key) {
		if value < 0x21 || value > 0x7e {
			return false
		}
	}
	return true
}

// ClusterIdentityAPI returns the identity of the addressed node to a cluster-key holder.
func ClusterIdentityAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authorized := middleware.IsClusterAPIKeyRequest(r.Context())
		if !authorized && cfg != nil && db != nil && cfg.FirstRun && validClusterAPIKey(cfg.ClusterAPIKey) {
			keyStateExists, stateErr := model.HasClusterAPIKeyState(db)
			parts := strings.Fields(r.Header.Get("Authorization"))
			if stateErr == nil && !keyStateExists && len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && len(parts[1]) == len(cfg.ClusterAPIKey) {
				authorized = subtle.ConstantTimeCompare([]byte(parts[1]), []byte(cfg.ClusterAPIKey)) == 1
			}
		}
		if !authorized {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if cfg == nil || db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_UNAVAILABLE", "Cluster services are unavailable", nil)
			return
		}
		instanceID, err := getClusterInstanceID()
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_UNAVAILABLE", "Cluster identity is unavailable", nil)
			return
		}
		identity := nodeIdentity(cfg)
		clusterID, exists, err := model.ReadClusterStateString(db, "cluster.id")
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_UNAVAILABLE", "Cluster identity is unavailable", nil)
			return
		}
		var response clusterIdentityResponse
		response.InstanceID = instanceID
		response.NodeID = identity.ID
		if !exists {
			response.Role = "standalone"
			writeSuccess(w, r, http.StatusOK, response)
			return
		}
		response.ClusterID = &clusterID
		primaryID, primaryURL, err := clusterPrimary(db, identity)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_UNAVAILABLE", "Cluster primary is unavailable", nil)
			return
		}
		if primaryID == identity.ID {
			response.Role = "primary"
		} else {
			response.Role = "member"
		}
		response.PrimaryURL = primaryURL
		response.JoinURL = clusterJoinURL(cfg, primaryURL)
		writeSuccess(w, r, http.StatusOK, response)
	}
}

type clusterIdentityResponse struct {
	InstanceID string  `json:"instance_id"`
	NodeID     string  `json:"node_id"`
	ClusterID  *string `json:"cluster_id"`
	Role       string  `json:"role"`
	PrimaryURL string  `json:"primary_url"`
	JoinURL    string  `json:"join_url"`
}

func getClusterInstanceID() (string, error) {
	clusterInstanceOnce.Do(func() {
		var bytes [16]byte
		if _, err := rand.Read(bytes[:]); err != nil {
			clusterInstanceErr = errors.New("cluster instance identity could not be generated")
			return
		}
		clusterInstanceID = hex.EncodeToString(bytes[:])
	})
	return clusterInstanceID, clusterInstanceErr
}

func clusterPrimary(db *gorm.DB, local model.ClusterNodeIdentity) (string, string, error) {
	primaryID, hasPrimary, err := model.ReadClusterStateString(db, "cluster.primary_node_id")
	if err != nil {
		return "", "", err
	}
	var nodes []model.ClusterNode
	if err := db.Order("id ASC").Find(&nodes).Error; err != nil {
		return "", "", err
	}
	if !hasPrimary {
		for _, node := range nodes {
			if node.Status != "offline" && node.Status != "removed" {
				primaryID = node.ID
				break
			}
		}
	}
	if primaryID == "" {
		primaryID = local.ID
	}
	if primaryID == local.ID {
		return primaryID, local.PublicURL, nil
	}
	for _, node := range nodes {
		if node.ID == primaryID {
			return primaryID, node.PublicURL, nil
		}
	}
	return "", "", errors.New("cluster primary node is not registered")
}

func clusterJoinURL(cfg *config.Config, primaryURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(primaryURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	basePath := strings.TrimSpace(cfg.Server.BaseURL)
	if basePath == "/" {
		basePath = ""
	}
	basePath = "/" + strings.Trim(basePath, "/")
	if basePath == "/" {
		basePath = ""
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + basePath + "/api/" + cfg.Server.APIVersion + "/server/" + cfg.Server.AdminPath + "/nodes/join"
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

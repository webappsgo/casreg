package handler

import (
	"time"

	"github.com/webappsgo/casreg/src/model"
)

type SupportArticleDetailResponse struct {
	Article      model.SupportArticle `json:"article"`
	RenderedHTML string               `json:"rendered_html"`
}

type SupportChatStatusResponse struct {
	Available       bool   `json:"available"`
	Reason          string `json:"reason,omitempty"`
	AvailableAgents int64  `json:"available_agents,omitempty"`
	ActiveChats     int64  `json:"active_chats,omitempty"`
	BusinessHours   bool   `json:"business_hours,omitempty"`
}

type PublicOrganizationMemberResponse struct {
	Username    string  `json:"username"`
	DisplayName *string `json:"display_name,omitempty"`
	AvatarURL   *string `json:"avatar_url,omitempty"`
	Role        *string `json:"role,omitempty"`
}

type ScanResultsResponse struct {
	Scan            model.ScanResult      `json:"scan"`
	Vulnerabilities []model.Vulnerability `json:"vulnerabilities"`
}

type PublicUserProfileContract struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name,omitempty"`
	AvatarURL   string `json:"avatar_url"`
	Bio         string `json:"bio,omitempty"`
	Website     string `json:"website,omitempty"`
	Location    string `json:"location,omitempty"`
	Email       string `json:"email,omitempty"`
	Verified    bool   `json:"verified"`
	CreatedAt   string `json:"created_at"`
}

type PublicOrganizationProfileContract struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	AvatarURL   string `json:"avatar_url"`
	Website     string `json:"website,omitempty"`
	Location    string `json:"location,omitempty"`
	CreatedAt   string `json:"created_at"`
	MemberCount int    `json:"member_count"`
}

type PublicImageContract struct {
	Registry      string     `json:"registry"`
	Name          string     `json:"name"`
	Title         string     `json:"title"`
	Description   string     `json:"description"`
	URL           string     `json:"url"`
	PullReference string     `json:"pull_reference"`
	Type          string     `json:"type"`
	OS            []string   `json:"os"`
	Architectures []string   `json:"architectures"`
	LastPushed    *time.Time `json:"last_pushed,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	PullCount     int64      `json:"pull_count"`
	Size          int64      `json:"size"`
	TagCount      int        `json:"tag_count"`
	Tags          []struct {
		Name          string `json:"name"`
		Digest        string `json:"digest"`
		Size          int64  `json:"size"`
		OS            string `json:"os"`
		Architecture  string `json:"architecture"`
		ScanStatus    string `json:"scan_status"`
		CriticalCount int    `json:"critical_count"`
		Signature     string `json:"signature"`
	} `json:"tags"`
}

type HealthClusterContract struct {
	Enabled   bool     `json:"enabled"`
	Status    string   `json:"status,omitempty"`
	Primary   string   `json:"primary,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	NodeCount int      `json:"node_count,omitempty"`
	Role      string   `json:"role,omitempty"`
}

type HealthFeatureMap map[string]any

func (HealthFeatureMap) OpenAPISchema() map[string]any {
	feature := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"enabled":  map[string]string{"type": "boolean"},
			"running":  map[string]string{"type": "boolean"},
			"state":    map[string]string{"type": "string"},
			"status":   map[string]string{"type": "string"},
			"hostname": map[string]string{"type": "string"},
			"provider": map[string]string{"type": "string"},
			"fallback": map[string]string{"type": "boolean"},
		},
	}
	return map[string]any{
		"type": "object",
		"additionalProperties": map[string]any{
			"oneOf": []any{feature, map[string]string{"type": "string"}, map[string]string{"type": "boolean"}},
		},
	}
}

type HealthDataContract struct {
	Project        map[string]string `json:"project"`
	Status         string            `json:"status"`
	PendingRestart bool              `json:"pending_restart,omitempty"`
	RestartReason  []string          `json:"restart_reason,omitempty"`
	Maintenance    *struct {
		Reason  string `json:"reason,omitempty"`
		Message string `json:"message,omitempty"`
	} `json:"maintenance,omitempty"`
	Version   string                `json:"version"`
	GoVersion string                `json:"go_version"`
	Build     map[string]string     `json:"build"`
	Uptime    string                `json:"uptime"`
	Mode      string                `json:"mode"`
	Timestamp time.Time             `json:"timestamp"`
	Cluster   HealthClusterContract `json:"cluster"`
	Features  HealthFeatureMap      `json:"features"`
	Checks    map[string]string     `json:"checks"`
	Stats     map[string]uint64     `json:"stats"`
}

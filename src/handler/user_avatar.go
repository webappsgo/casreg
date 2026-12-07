package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"regexp"
	"strconv"

	"github.com/go-chi/chi/v5"
	_ "github.com/sergeymakinen/go-ico"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	"golang.org/x/image/webp"
	"gorm.io/gorm"
)

const maxAvatarBytes = 2 << 20

type avatarVariant struct {
	Digest      string `json:"digest"`
	ContentType string `json:"content_type"`
}

var avatarPathPattern = regexp.MustCompile(`^(user|org)_([0-9]+)_(original|256|128|64|32)\.png$`)

func UserAvatarAPI(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			var current model.User
			if err := db.First(&current, user.ID).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "Account does not exist", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, avatarResponse(current, r))
		case http.MethodPost:
			if store == nil {
				writeError(w, r, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "Avatar storage is unavailable", nil)
				return
			}
			data, err := readAvatarUpload(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_AVATAR", err.Error(), nil)
				return
			}
			if err := saveUserAvatar(db, store, user.ID, data); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_AVATAR", err.Error(), nil)
				return
			}
			var current model.User
			if err := db.First(&current, user.ID).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read the saved avatar", nil)
				return
			}
			writeSuccess(w, r, http.StatusCreated, avatarResponse(current, r))
		case http.MethodPatch:
			var request struct {
				Type string `json:"type"`
			}
			if decodeIdentityRequest(w, r, &request) != nil || request.Type != "gravatar" && request.Type != "upload" {
				writeError(w, r, http.StatusBadRequest, "INVALID_AVATAR", "Avatar type must be gravatar or upload", nil)
				return
			}
			var current model.User
			if err := db.First(&current, user.ID).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "Account does not exist", nil)
				return
			}
			if request.Type == "upload" && current.AvatarFiles == "{}" {
				writeError(w, r, http.StatusConflict, "AVATAR_NOT_FOUND", "Upload an avatar before selecting it", nil)
				return
			}
			if request.Type == "gravatar" {
				if err := resetUserAvatar(db, store, &current); err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to reset the avatar", nil)
					return
				}
			} else if err := db.Model(&model.User{}).Where("id = ?", user.ID).Update("avatar_type", "upload").Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update the avatar", nil)
				return
			}
			_ = db.First(&current, user.ID).Error
			writeSuccess(w, r, http.StatusOK, avatarResponse(current, r))
		case http.MethodDelete:
			var current model.User
			if err := db.First(&current, user.ID).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "Account does not exist", nil)
				return
			}
			if err := resetUserAvatar(db, store, &current); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to reset the avatar", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, avatarResponse(current, r))
		default:
			w.Header().Set("Allow", "GET, HEAD, POST, PATCH, DELETE")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

// OrganizationAvatarAPI manages the avatar for an organization the caller administers.
func OrganizationAvatarAPI(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil && r.Method != http.MethodGet {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var organization model.Organization
		if err := db.Where("name = ?", model.NormalizePublicName(chi.URLParam(r, "slug"))).First(&organization).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		if r.Method == http.MethodGet && !organizationPublic(organization) && (user == nil || !organization.IsMember(db, user.ID)) {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		if r.Method != http.MethodGet && (user == nil || !user.IsAdmin() && !organization.IsAdmin(db, user.ID)) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization administration permission is required", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			writeSuccess(w, r, http.StatusOK, organizationAvatarResponse(organization, r))
		case http.MethodPost:
			if store == nil {
				writeError(w, r, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "Avatar storage is unavailable", nil)
				return
			}
			data, err := readAvatarUpload(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_AVATAR", err.Error(), nil)
				return
			}
			if err := saveOrganizationAvatar(db, store, organization.ID, data); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_AVATAR", err.Error(), nil)
				return
			}
			if err := db.First(&organization, organization.ID).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read the saved avatar", nil)
				return
			}
			writeSuccess(w, r, http.StatusCreated, organizationAvatarResponse(organization, r))
		case http.MethodPatch:
			var request struct {
				Type string `json:"type"`
			}
			if decodeIdentityRequest(w, r, &request) != nil || request.Type != "gravatar" && request.Type != "upload" {
				writeError(w, r, http.StatusBadRequest, "INVALID_AVATAR", "Avatar type must be gravatar or upload", nil)
				return
			}
			if request.Type == "upload" {
				if organization.AvatarFiles == "{}" {
					writeError(w, r, http.StatusConflict, "AVATAR_NOT_FOUND", "Upload an avatar before selecting it", nil)
					return
				}
				if err := db.Model(&model.Organization{}).Where("id = ?", organization.ID).Update("avatar_type", "upload").Error; err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update the avatar", nil)
					return
				}
				organization.AvatarType = "upload"
			} else if err := resetOrganizationAvatar(db, store, &organization); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to reset the avatar", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, organizationAvatarResponse(organization, r))
		case http.MethodDelete:
			if err := resetOrganizationAvatar(db, store, &organization); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to reset the avatar", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, organizationAvatarResponse(organization, r))
		default:
			w.Header().Set("Allow", "GET, HEAD, POST, PATCH, DELETE")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

func organizationAvatarResponse(organization model.Organization, r *http.Request) any {
	if organization.AvatarType == "upload" {
		urls := map[string]string{}
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/org_%d_%s.png", organization.ID, size)
		}
		return map[string]any{"type": "upload", "urls": urls}
	}
	return map[string]any{"type": "gravatar", "url": gravatarURL(organization.Name, 256, r)}
}

func resetOrganizationAvatar(db *gorm.DB, store storage.Storage, organization *model.Organization) error {
	old := decodeAvatarVariants(organization.AvatarFiles)
	if err := db.Model(&model.Organization{}).Where("id = ?", organization.ID).Updates(map[string]any{"avatar_type": "gravatar", "avatar_url": "", "avatar_files": "{}"}).Error; err != nil {
		return err
	}
	cleanupOwnerAvatarVariants(store, "organizations", organization.ID, old)
	organization.AvatarType, organization.AvatarURL, organization.AvatarFiles = "gravatar", "", "{}"
	return nil
}

func UserAvatarFile(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		matches := avatarPathPattern.FindStringSubmatch(chi.URLParam(r, "filename"))
		if len(matches) != 4 || store == nil {
			http.NotFound(w, r)
			return
		}
		id64, err := strconv.ParseUint(matches[2], 10, 64)
		if err != nil || id64 == 0 {
			http.NotFound(w, r)
			return
		}
		requesting := middleware.GetUserFromContext(r.Context())
		ownerType, ownerID := matches[1], uint(id64)
		var files string
		isPublic := false
		canView := false
		if ownerType == "user" {
			var user model.User
			if err := db.First(&user, ownerID).Error; err != nil {
				http.NotFound(w, r)
				return
			}
			files, isPublic = user.AvatarFiles, user.Visibility == model.VisibilityPublic
			canView = requesting != nil && requesting.ID == ownerID
		} else {
			var organization model.Organization
			if err := db.First(&organization, ownerID).Error; err != nil {
				http.NotFound(w, r)
				return
			}
			files, isPublic = organization.AvatarFiles, organizationPublic(organization)
			canView = requesting != nil && organization.IsMember(db, requesting.ID)
		}
		if !isPublic && !canView {
			http.NotFound(w, r)
			return
		}
		var variants map[string]avatarVariant
		if json.Unmarshal([]byte(files), &variants) != nil {
			http.NotFound(w, r)
			return
		}
		variant, exists := variants[matches[3]]
		if !exists || variant.Digest == "" {
			http.NotFound(w, r)
			return
		}
		storageOwner := "users"
		if ownerType == "org" {
			storageOwner = "organizations"
		}
		body, err := store.Get("avatars", fmt.Sprintf("%s/%d", storageOwner, ownerID), variant.Digest)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() { _ = body.Close() }()
		w.Header().Set("Content-Type", variant.ContentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("ETag", `"`+variant.Digest+`"`)
		if isPublic {
			w.Header().Set("Cache-Control", "public, max-age=300")
		} else {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		if r.Header.Get("If-None-Match") == `"`+variant.Digest+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if _, err := io.Copy(w, body); err != nil {
			return
		}
	}
}

func readAvatarUpload(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+(1<<20))
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, errors.New("avatar upload must use multipart form data")
	}
	var data []byte
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("avatar upload is malformed")
		}
		if part.FormName() != "file" || data != nil {
			_ = part.Close()
			return nil, errors.New("upload exactly one image in the file field")
		}
		data, err = io.ReadAll(io.LimitReader(part, maxAvatarBytes+1))
		_ = part.Close()
		if err != nil || len(data) > maxAvatarBytes {
			return nil, errors.New("avatar image exceeds the 2 MiB limit")
		}
	}
	if len(data) == 0 {
		return nil, errors.New("an avatar image is required")
	}
	return data, nil
}

func saveUserAvatar(db *gorm.DB, store storage.Storage, userID uint, data []byte) error {
	var current model.User
	if err := db.First(&current, userID).Error; err != nil {
		return errors.New("account does not exist")
	}
	return saveOwnerAvatar(db, store, "user", userID, current.AvatarFiles, data)
}

func saveOrganizationAvatar(db *gorm.DB, store storage.Storage, organizationID uint, data []byte) error {
	var current model.Organization
	if err := db.First(&current, organizationID).Error; err != nil {
		return errors.New("organization does not exist")
	}
	return saveOwnerAvatar(db, store, "org", organizationID, current.AvatarFiles, data)
}

func saveOwnerAvatar(db *gorm.DB, store storage.Storage, ownerType string, ownerID uint, oldRaw string, data []byte) error {
	if store == nil || ownerID == 0 {
		return errors.New("avatar storage is unavailable")
	}
	decoded, _, _, err := decodeAvatar(data)
	if err != nil {
		return err
	}
	width, height := decoded.Bounds().Dx(), decoded.Bounds().Dy()
	if width < 64 || height < 64 || width*height > 16_000_000 {
		return errors.New("avatar dimensions must be at least 64 by 64 and no more than 16 megapixels")
	}
	storageOwner := "users"
	if ownerType == "org" {
		storageOwner = "organizations"
	}
	size := min(1024, min(width, height))
	bounds := decoded.Bounds()
	crop := image.Rect(bounds.Min.X+(bounds.Dx()-size)/2, bounds.Min.Y+(bounds.Dy()-size)/2, bounds.Min.X+(bounds.Dx()-size)/2+size, bounds.Min.Y+(bounds.Dy()-size)/2+size)
	variants := map[string]avatarVariant{}
	rendered := map[int]avatarVariant{}
	for _, target := range []struct {
		name string
		size int
	}{{"original", size}, {"256", 256}, {"128", 128}, {"64", 64}, {"32", 32}} {
		variantSize := target.size
		if existing, ok := rendered[variantSize]; ok {
			variants[target.name] = existing
			continue
		}
		canvas := image.NewRGBA(image.Rect(0, 0, variantSize, variantSize))
		xdraw.CatmullRom.Scale(canvas, canvas.Bounds(), decoded, crop, draw.Over, nil)
		var output bytes.Buffer
		if err := png.Encode(&output, canvas); err != nil {
			return errors.New("avatar image could not be converted")
		}
		digest, err := store.Put("avatars", fmt.Sprintf("%s/%d", storageOwner, ownerID), bytes.NewReader(output.Bytes()), int64(output.Len()))
		if err != nil {
			cleanupOwnerAvatarVariants(store, storageOwner, ownerID, variants)
			return errors.New("avatar image could not be stored")
		}
		variants[target.name] = avatarVariant{Digest: digest, ContentType: "image/png"}
		rendered[variantSize] = variants[target.name]
	}
	encoded, err := json.Marshal(variants)
	if err != nil {
		cleanupOwnerAvatarVariants(store, storageOwner, ownerID, variants)
		return err
	}
	old := decodeAvatarVariants(oldRaw)
	prefix := "user"
	modelType := any(&model.User{})
	if ownerType == "org" {
		prefix = "org"
		modelType = &model.Organization{}
	}
	avatarURL := fmt.Sprintf("/uploads/avatars/%s_%d_256.png", prefix, ownerID)
	if err := db.Model(modelType).Where("id = ?", ownerID).Updates(map[string]any{"avatar_type": "upload", "avatar_url": avatarURL, "avatar_files": string(encoded)}).Error; err != nil {
		cleanupOwnerAvatarVariants(store, storageOwner, ownerID, variants)
		return errors.New("avatar image could not be saved")
	}
	cleanupOwnerAvatarVariants(store, storageOwner, ownerID, old)
	return nil
}

func decodeAvatar(data []byte) (image.Image, string, string, error) {
	if len(data) == 0 || len(data) > maxAvatarBytes {
		return nil, "", "", errors.New("avatar image exceeds the 2 MiB limit")
	}
	mimeType := http.DetectContentType(data[:min(len(data), 512)])
	if len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
		mimeType = "image/webp"
	}
	allowed := map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/bmp": true, "image/webp": true, "image/x-icon": true, "image/vnd.microsoft.icon": true}
	if !allowed[mimeType] {
		return nil, "", "", errors.New("avatar must be a PNG, JPEG, GIF, BMP, WebP, or ICO image")
	}
	decodedConfig, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", "", errors.New("avatar image is invalid")
	}
	if decodedConfig.Width < 64 || decodedConfig.Height < 64 || decodedConfig.Height <= 0 || decodedConfig.Width > 16_000_000/decodedConfig.Height {
		return nil, "", "", errors.New("avatar dimensions must be at least 64 by 64 and no more than 16 megapixels")
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(data))
	if err != nil || decodedFormat != format {
		return nil, "", "", errors.New("avatar image is invalid")
	}
	contentType := map[string]string{"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "bmp": "image/bmp", "webp": "image/webp", "ico": "image/png"}[format]
	if contentType == "" {
		return nil, "", "", errors.New("avatar image format is unsupported")
	}
	return decoded, format, contentType, nil
}

func avatarResponse(user model.User, r *http.Request) any {
	if user.AvatarType == "upload" {
		urls := map[string]string{}
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/user_%d_%s.png", user.ID, size)
		}
		return map[string]any{"type": "upload", "urls": urls}
	}
	profile := profileResponse(user, r)
	return profile.Avatar
}

func resetUserAvatar(db *gorm.DB, store storage.Storage, user *model.User) error {
	old := decodeAvatarVariants(user.AvatarFiles)
	if err := db.Model(&model.User{}).Where("id = ?", user.ID).Updates(map[string]any{"avatar_type": "gravatar", "avatar_url": "", "avatar_files": "{}"}).Error; err != nil {
		return err
	}
	cleanupAvatarVariants(store, user.ID, old)
	user.AvatarType, user.AvatarURL, user.AvatarFiles = "gravatar", "", "{}"
	return nil
}

func decodeAvatarVariants(raw string) map[string]avatarVariant {
	variants := map[string]avatarVariant{}
	_ = json.Unmarshal([]byte(raw), &variants)
	return variants
}

func cleanupAvatarVariants(store storage.Storage, userID uint, variants map[string]avatarVariant) {
	cleanupOwnerAvatarVariants(store, "users", userID, variants)
}

func cleanupOwnerAvatarVariants(store storage.Storage, ownerType string, ownerID uint, variants map[string]avatarVariant) {
	if store == nil {
		return
	}
	seen := map[string]bool{}
	for _, variant := range variants {
		if variant.Digest != "" && !seen[variant.Digest] {
			_ = store.Delete("avatars", fmt.Sprintf("%s/%d", ownerType, ownerID), variant.Digest)
			seen[variant.Digest] = true
		}
	}
}

func init() {
	image.RegisterFormat("bmp", "BM", bmp.Decode, bmp.DecodeConfig)
	image.RegisterFormat("webp", "RIFF????WEBP", webp.Decode, webp.DecodeConfig)
}

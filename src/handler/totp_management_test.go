package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestUserTOTPManagementRequiresCurrentPasswordAndReportsStatus(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	user := model.User{Username: "security-user", Email: "security@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	start := UserTOTPManagement(db, "start")
	badPassword := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/start", strings.NewReader(`{"current_password":"`+testutil.Credential(t, "")+`"}`)).WithContext(ctx)
	start.ServeHTTP(badPassword, request)
	if badPassword.Code != http.StatusUnauthorized {
		t.Fatalf("invalid password status=%d body=%s", badPassword.Code, badPassword.Body.String())
	}
	validPassword := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/start", strings.NewReader(`{"current_password":"`+password+`"}`)).WithContext(ctx)
	start.ServeHTTP(validPassword, request)
	if validPassword.Code != http.StatusOK || !strings.Contains(validPassword.Body.String(), "otpauth://totp/") || !strings.Contains(validPassword.Body.String(), `"secret"`) {
		t.Fatalf("valid setup status=%d body=%s", validPassword.Code, validPassword.Body.String())
	}
	status := httptest.NewRecorder()
	UserTOTPManagement(db, "status").ServeHTTP(status, httptest.NewRequest(http.MethodGet, "/api/v1/users/security/2fa", nil).WithContext(ctx))
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled": false`) {
		t.Fatalf("pending enrollment status=%d body=%s", status.Code, status.Body.String())
	}
}

func TestUserTOTPManagementEnrollmentAcknowledgmentRecoveryAndDisable(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	user := model.User{Username: "factor-user", Email: "factor@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	call := func(action, body string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security", strings.NewReader(body)).WithContext(ctx)
		UserTOTPManagement(db, action).ServeHTTP(response, request)
		return response
	}
	started := call("start", `{"current_password":"`+password+`"}`)
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &setup) != nil || setup.Data.Secret == "" {
		t.Fatalf("start status=%d body=%s", started.Code, started.Body.String())
	}
	verified := call("verify", `{"code":"`+totpManagementCode(setup.Data.Secret)+`"}`)
	var enrollment struct {
		Data struct {
			Keys              []string `json:"recovery_keys"`
			AcknowledgementID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if verified.Code != http.StatusOK || json.Unmarshal(verified.Body.Bytes(), &enrollment) != nil || len(enrollment.Data.Keys) != 10 || enrollment.Data.AcknowledgementID == "" {
		t.Fatalf("verify status=%d body=%s", verified.Code, verified.Body.String())
	}
	ack := call("ack", `{"acknowledgement_id":"`+enrollment.Data.AcknowledgementID+`","acknowledged":true}`)
	if ack.Code != http.StatusOK {
		t.Fatalf("acknowledgment status=%d body=%s", ack.Code, ack.Body.String())
	}
	recovery := httptest.NewRecorder()
	UserTOTPManagement(db, "status").ServeHTTP(recovery, httptest.NewRequest(http.MethodGet, "/api/v1/users/security/recovery", nil).WithContext(ctx))
	if recovery.Code != http.StatusOK || !strings.Contains(recovery.Body.String(), `"recovery_keys_remaining": 10`) {
		t.Fatalf("recovery status=%d body=%s", recovery.Code, recovery.Body.String())
	}
	proof := totpManagementCode(setup.Data.Secret)
	regenerated := call("regenerate", `{"current_password":"`+password+`","totp_code":"`+proof+`"}`)
	if regenerated.Code != http.StatusOK || strings.Count(regenerated.Body.String(), `"recovery_keys"`) != 1 {
		t.Fatalf("regenerate status=%d body=%s", regenerated.Code, regenerated.Body.String())
	}
	if bad := call("disable", `{"current_password":"`+password+`","totp_code":"invalid"}`); bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid disable proof status=%d body=%s", bad.Code, bad.Body.String())
	}
	if missingPassword := call("disable", `{"totp_code":"`+totpManagementCode(setup.Data.Secret)+`"}`); missingPassword.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disable without current password status=%d body=%s", missingPassword.Code, missingPassword.Body.String())
	}
	if bothFactors := call("disable", `{"current_password":"`+password+`","totp_code":"`+totpManagementCode(setup.Data.Secret)+`","recovery_key":"unused"}`); bothFactors.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disable with two second factors status=%d body=%s", bothFactors.Code, bothFactors.Body.String())
	}
	if disabled := call("disable", `{"current_password":"`+password+`","totp_code":"`+totpManagementCode(setup.Data.Secret)+`"}`); disabled.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
}

func totpManagementCode(secret string) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(time.Now().Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	result := mac.Sum(nil)
	offset := result[len(result)-1] & 0x0f
	value := binary.BigEndian.Uint32(result[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000)
}

package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestBotPrescreenReturnsDeterministicEditableSuggestions(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/support/bot/prescreen", strings.NewReader(`{"message":"Production down: docker push fails with manifest unknown"}`))
	response := httptest.NewRecorder()
	BotPrescreen(nil).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Category       string `json:"category"`
			Priority       string `json:"priority"`
			TicketRequired bool   `json:"ticket_required"`
			Solution       string `json:"solution"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.Category != "technical-issue" || result.Data.Priority != "critical" || result.Data.TicketRequired || !strings.Contains(result.Data.Solution, "registry URL") {
		t.Fatalf("unexpected deterministic suggestion: %+v", result.Data)
	}
}

func TestBotPrescreenRequiresDescription(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/support/bot/prescreen", strings.NewReader(`{"message":"  "}`))
	response := httptest.NewRecorder()
	BotPrescreen(nil).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestGuestVerificationGETIsReadOnlyAndPOSTConfirms(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:guest-verify-read-only?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Ticket{}, &model.TicketComment{}, &model.GuestSupportTicket{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "guest-test-owner", Email: "guest-test-owner@example.test", PasswordHash: "unused", IsActive: false}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	ticket := model.Ticket{UserID: owner.ID, GuestEmail: "guest@example.test", Title: "Guest request", Description: "Needs help", Status: model.StatusDraft, Priority: model.PriorityMedium}
	if err := db.Create(&ticket).Error; err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 64)
	digest := sha256.Sum256([]byte(token))
	guest := model.GuestSupportTicket{TicketID: ticket.ID, Email: "guest@example.test", TokenHash: hex.EncodeToString(digest[:]), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := db.Create(&guest).Error; err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "csrf-")}}
	getRequest := httptest.NewRequest(http.MethodGet, "https://registry.example.com/support/verify?token="+token, nil)
	getRequest.Header.Set("Accept", "text/html")
	verifyPage := middleware.Security(cfg)(VerifyGuestSupportTicket(cfg, db))
	verifyPage.ServeHTTP(get, getRequest)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `name="action" value="verify"`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}
	var csrf *http.Cookie
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil || !strings.Contains(get.Body.String(), `value="`+csrf.Value+`"`) {
		t.Fatal("GET did not issue a CSRF cookie and form token")
	}
	var unchanged model.GuestSupportTicket
	if err := db.First(&unchanged, guest.ID).Error; err != nil || unchanged.VerifiedAt != nil {
		t.Fatalf("GET changed verification state: %+v err=%v", unchanged, err)
	}
	form := url.Values{"action": {"verify"}, "csrf_token": {csrf.Value}}
	post := httptest.NewRecorder()
	postRequest := httptest.NewRequest(http.MethodPost, "https://registry.example.com/support/verify?token="+token, strings.NewReader(form.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.Header.Set("Origin", "https://registry.example.com")
	postRequest.AddCookie(csrf)
	middleware.Security(cfg)(ReplyToGuestSupportTicket(cfg, db)).ServeHTTP(post, postRequest)
	if post.Code != http.StatusOK {
		t.Fatalf("POST status=%d body=%s", post.Code, post.Body.String())
	}
	if err := db.First(&unchanged, guest.ID).Error; err != nil || unchanged.VerifiedAt == nil {
		t.Fatalf("POST did not verify address: %+v err=%v", unchanged, err)
	}
	if err := db.First(&ticket, ticket.ID).Error; err != nil || ticket.Status != model.StatusOpen {
		t.Fatalf("POST did not submit ticket: status=%s err=%v", ticket.Status, err)
	}
}

func TestSupportArticleAPIEnforcesVisibilityAuthoringAndArchiveRules(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:support-article-api?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.SupportArticle{}); err != nil {
		t.Fatal(err)
	}
	author := model.User{Username: "support-article-author", Email: "support-article-author@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	other := model.User{Username: "support-article-other", Email: "support-article-other@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	admin := model.User{Username: "support-article-admin", Email: "support-article-admin@example.test", PasswordHash: "unused", Role: model.RoleAdmin}
	for _, user := range []*model.User{&author, &other, &admin} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	articles := []model.SupportArticle{
		{Slug: "public-guide", Title: "Public guide", Body: "registry upload", Visibility: model.VisibilityPublic, State: "published", AuthorID: author.ID},
		{Slug: "private-guide", Title: "Private guide", Body: "internal keyword", Visibility: model.VisibilityInternal, State: "published", AuthorID: author.ID},
		{Slug: "draft-guide", Title: "Draft guide", Body: "draft keyword", Visibility: model.VisibilityPublic, State: "draft", AuthorID: author.ID},
		{Slug: "other-draft", Title: "Other draft", Body: "other", Visibility: model.VisibilityPublic, State: "draft", AuthorID: other.ID},
	}
	for index := range articles {
		if err := db.Create(&articles[index]).Error; err != nil {
			t.Fatal(err)
		}
	}
	public := httptest.NewRecorder()
	SupportArticles(nil, db).ServeHTTP(public, httptest.NewRequest(http.MethodGet, "/articles?q=registry", nil))
	if public.Code != http.StatusOK || !strings.Contains(public.Body.String(), "public-guide") || strings.Contains(public.Body.String(), "private-guide") || strings.Contains(public.Body.String(), "draft-guide") {
		t.Fatalf("public article search leaked filtered content: status=%d body=%s", public.Code, public.Body.String())
	}
	staffCtx := context.WithValue(context.Background(), middleware.UserContextKey, &author)
	drafts := httptest.NewRecorder()
	SupportArticles(nil, db).ServeHTTP(drafts, httptest.NewRequest(http.MethodGet, "/articles?state=draft", nil).WithContext(staffCtx))
	if drafts.Code != http.StatusOK || !strings.Contains(drafts.Body.String(), "draft-guide") || strings.Contains(drafts.Body.String(), "other-draft") {
		t.Fatalf("staff draft list was not author-scoped: status=%d body=%s", drafts.Code, drafts.Body.String())
	}
	lookup := func(user *model.User, slug string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/articles/"+slug, nil)
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("id", slug)
		request = request.WithContext(context.WithValue(context.WithValue(request.Context(), chi.RouteCtxKey, ctx), middleware.UserContextKey, user))
		response := httptest.NewRecorder()
		SupportArticleByID(db).ServeHTTP(response, request)
		return response
	}
	if response := lookup(nil, "private-guide"); response.Code != http.StatusNotFound {
		t.Fatalf("public reader can fetch internal article: %d %s", response.Code, response.Body.String())
	}
	if response := lookup(&author, "private-guide"); response.Code != http.StatusOK {
		t.Fatalf("support staff cannot fetch internal article: %d %s", response.Code, response.Body.String())
	}
	create := func(user *model.User, body string) *httptest.ResponseRecorder {
		request := supportHandlerRequest(http.MethodPost, "/articles", body, user, "")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		SaveSupportArticle(db, false).ServeHTTP(response, request)
		return response
	}
	if response := create(nil, `{"title":"Blocked","slug":"blocked","body":"body","visibility":"public"}`); response.Code != http.StatusForbidden {
		t.Fatalf("guest article creation status=%d body=%s", response.Code, response.Body.String())
	}
	if response := create(&author, `{"title":"Need approval","slug":"needs-approval","body":"body","visibility":"public","state":"published"}`); response.Code != http.StatusForbidden {
		t.Fatalf("support agent directly published an article: %d %s", response.Code, response.Body.String())
	}
	created := create(&author, `{"title":"Need approval","body":"body","visibility":"internal"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), "need-approval") {
		t.Fatalf("support draft creation status=%d body=%s", created.Code, created.Body.String())
	}
	updateRequest := supportHandlerRequest(http.MethodPut, "/articles/"+strconvTokenID(articles[0].ID), `{"title":"Changed","slug":"changed","body":"body","visibility":"public"}`, &other, strconvTokenID(articles[0].ID))
	update := httptest.NewRecorder()
	SaveSupportArticle(db, true).ServeHTTP(update, updateRequest)
	if update.Code != http.StatusForbidden {
		t.Fatalf("non-owner article update status=%d body=%s", update.Code, update.Body.String())
	}
	archiveRequest := supportHandlerRequest(http.MethodPost, "/articles/"+strconvTokenID(articles[0].ID), "", &author, strconvTokenID(articles[0].ID))
	archive := httptest.NewRecorder()
	ArchiveSupportArticle(db).ServeHTTP(archive, archiveRequest)
	if archive.Code != http.StatusForbidden {
		t.Fatalf("support agent archived article without admin access: %d", archive.Code)
	}
	archiveRequest = supportHandlerRequest(http.MethodPost, "/articles/"+strconvTokenID(articles[0].ID), "", &admin, strconvTokenID(articles[0].ID))
	archive = httptest.NewRecorder()
	ArchiveSupportArticle(db).ServeHTTP(archive, archiveRequest)
	if archive.Code != http.StatusOK {
		t.Fatalf("admin archive status=%d body=%s", archive.Code, archive.Body.String())
	}
	var archived model.SupportArticle
	if err := db.First(&archived, articles[0].ID).Error; err != nil || archived.State != "archived" {
		t.Fatalf("archive state = %q, err=%v", archived.State, err)
	}
}

func TestSupportChatCreationMessagesAndClosure(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:support-chat-lifecycle?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.SupportAgentProfile{}, &model.SupportChatSession{}, &model.SupportChatMessage{}, &model.Notification{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "chat-user", Email: "chat-user@example.test", PasswordHash: "unused", Role: model.RoleUser}
	agent := model.User{Username: "chat-agent", Email: "chat-agent@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&agent).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.SupportAgentProfile{UserID: agent.ID, Availability: "available"}).Error; err != nil {
		t.Fatal(err)
	}
	userContext := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	start := httptest.NewRecorder()
	StartSupportChat(nil, db).ServeHTTP(start, httptest.NewRequest(http.MethodPost, "/support/chat", strings.NewReader(`{"topic":"Registry upload"}`)).WithContext(userContext))
	if start.Code != http.StatusCreated {
		t.Fatalf("chat creation status=%d body=%s", start.Code, start.Body.String())
	}
	var session model.SupportChatSession
	if err := db.First(&session).Error; err != nil || session.UserID != user.ID || session.AgentID == nil || *session.AgentID != agent.ID || session.Topic != "Registry upload" {
		t.Fatalf("chat session = %+v, err=%v", session, err)
	}
	messageRequest := supportHandlerRequest(http.MethodPost, "/support/chat/sessions/"+strconvTokenID(session.ID), `{"message":"Please review this push."}`, &user, strconvTokenID(session.ID))
	messageRequest.Header.Set("Content-Type", "application/json")
	message := httptest.NewRecorder()
	SupportChatSessionHandler(nil, db).ServeHTTP(message, messageRequest)
	if message.Code != http.StatusCreated || !strings.Contains(message.Body.String(), "Please review this push.") {
		t.Fatalf("chat message status=%d body=%s", message.Code, message.Body.String())
	}
	transcriptRequest := supportHandlerRequest(http.MethodGet, "/support/chat/sessions/"+strconvTokenID(session.ID), "", &user, strconvTokenID(session.ID))
	transcript := httptest.NewRecorder()
	SupportChatSessionHandler(nil, db).ServeHTTP(transcript, transcriptRequest)
	if transcript.Code != http.StatusOK || !strings.Contains(transcript.Body.String(), "Please review this push.") {
		t.Fatalf("chat transcript status=%d body=%s", transcript.Code, transcript.Body.String())
	}
	endRequest := supportHandlerRequest(http.MethodPost, "/support/chat/sessions/"+strconvTokenID(session.ID)+"/end", "", &user, strconvTokenID(session.ID))
	ended := httptest.NewRecorder()
	EndSupportChat(nil, db).ServeHTTP(ended, endRequest)
	if ended.Code != http.StatusOK {
		t.Fatalf("chat end status=%d body=%s", ended.Code, ended.Body.String())
	}
	if err := db.First(&session, session.ID).Error; err != nil || session.Status != "ended" || session.EndedAt == nil {
		t.Fatalf("chat session was not closed: %+v err=%v", session, err)
	}
}

func TestSupportAgentAndCannedResponseAPIsEnforceRolesAndOwnership(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:support-agent-and-canned?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.SupportAgentProfile{}, &model.SupportCannedResponse{}, &model.Ticket{}, &model.SupportChatSession{}); err != nil {
		t.Fatal(err)
	}
	staff := model.User{Username: "support-agent-api", Email: "support-agent-api@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	other := model.User{Username: "support-agent-other", Email: "support-agent-other@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	admin := model.User{Username: "support-agent-admin", Email: "support-agent-admin@example.test", PasswordHash: "unused", Role: model.RoleAdmin}
	for _, user := range []*model.User{&staff, &other, &admin} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, profile := range []model.SupportAgentProfile{
		{UserID: staff.ID, DisplayName: "Active Agent", Availability: "available", LastActivity: time.Now().UTC()},
		{UserID: other.ID, DisplayName: "Stale Agent", Availability: "available", LastActivity: time.Now().UTC().Add(-time.Hour)},
	} {
		if err := db.Create(&profile).Error; err != nil {
			t.Fatal(err)
		}
	}
	ctxFor := func(user *model.User) context.Context {
		return context.WithValue(context.Background(), middleware.UserContextKey, user)
	}
	statusRequest := httptest.NewRequest(http.MethodPost, "/agents/status", strings.NewReader(`{"availability":"away","display_name":"  On call  ","specialties":["registry"]}`)).WithContext(ctxFor(&staff))
	statusRequest.Header.Set("Content-Type", "application/json")
	status := httptest.NewRecorder()
	SupportAgentAPI(nil, db, "status").ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"display_name": "On call"`) {
		t.Fatalf("agent status update = %d %s", status.Code, status.Body.String())
	}
	modeRequest := httptest.NewRequest(http.MethodPost, "/agents/mode", strings.NewReader(`{"enabled":true}`)).WithContext(ctxFor(&staff))
	modeRequest.Header.Set("Content-Type", "application/json")
	mode := httptest.NewRecorder()
	SupportAgentAPI(nil, db, "mode").ServeHTTP(mode, modeRequest)
	if mode.Code != http.StatusOK || !strings.Contains(mode.Body.String(), `"support_mode": true`) {
		t.Fatalf("support-mode update = %d %s", mode.Code, mode.Body.String())
	}
	invalidStatusRequest := httptest.NewRequest(http.MethodPost, "/agents/status", strings.NewReader(`{"availability":"unknown"}`)).WithContext(ctxFor(&staff))
	invalidStatusRequest.Header.Set("Content-Type", "application/json")
	invalidStatus := httptest.NewRecorder()
	SupportAgentAPI(nil, db, "status").ServeHTTP(invalidStatus, invalidStatusRequest)
	if invalidStatus.Code != http.StatusBadRequest {
		t.Fatalf("invalid agent status = %d %s", invalidStatus.Code, invalidStatus.Body.String())
	}
	agentList := httptest.NewRecorder()
	SupportAgentAPI(nil, db, "list").ServeHTTP(agentList, httptest.NewRequest(http.MethodGet, "/agents", nil).WithContext(ctxFor(&staff)))
	if agentList.Code != http.StatusOK || !strings.Contains(agentList.Body.String(), `"availability": "away"`) {
		t.Fatalf("agent listing did not mark stale agent away: %d %s", agentList.Code, agentList.Body.String())
	}
	denied := httptest.NewRecorder()
	SupportAgentAPI(nil, db, "metrics").ServeHTTP(denied, httptest.NewRequest(http.MethodGet, "/agents/metrics", nil).WithContext(ctxFor(&staff)))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("support agent read admin metrics: %d %s", denied.Code, denied.Body.String())
	}
	metrics := httptest.NewRecorder()
	SupportAgentAPI(nil, db, "metrics").ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/agents/metrics", nil).WithContext(ctxFor(&admin)))
	if metrics.Code != http.StatusOK || !strings.Contains(metrics.Body.String(), `"available_agents": 1`) {
		t.Fatalf("admin support metrics = %d %s", metrics.Code, metrics.Body.String())
	}
	createCanned := func(user *model.User, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/responses", strings.NewReader(body)).WithContext(ctxFor(user))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		CannedResponseAPI(db, "create").ServeHTTP(response, request)
		return response
	}
	personal := createCanned(&staff, `{"title":"Registry check","content":"Check the registry URL."}`)
	if personal.Code != http.StatusCreated {
		t.Fatalf("personal canned response create = %d %s", personal.Code, personal.Body.String())
	}
	var personalRow model.SupportCannedResponse
	if err := db.Where("title = ?", "Registry check").First(&personalRow).Error; err != nil {
		t.Fatal(err)
	}
	if personalRow.Scope != "personal" || personalRow.OwnerID != staff.ID {
		t.Fatalf("personal canned response ownership = %+v", personalRow)
	}
	if response := createCanned(&staff, `{"title":"System","content":"Shared","scope":"system"}`); response.Code != http.StatusForbidden {
		t.Fatalf("support agent created a system response: %d %s", response.Code, response.Body.String())
	}
	system := createCanned(&admin, `{"title":"System","content":"Shared","scope":"system"}`)
	if system.Code != http.StatusCreated {
		t.Fatalf("admin system response create = %d %s", system.Code, system.Body.String())
	}
	foreign := model.SupportCannedResponse{OwnerID: other.ID, Scope: "personal", Title: "Foreign", Content: "Private", Active: true}
	if err := db.Create(&foreign).Error; err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	CannedResponseAPI(db, "list").ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/responses", nil).WithContext(ctxFor(&staff)))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Registry check") || !strings.Contains(list.Body.String(), "System") || strings.Contains(list.Body.String(), "Foreign") {
		t.Fatalf("canned response list crossed ownership: %d %s", list.Code, list.Body.String())
	}
	update := httptest.NewRecorder()
	updateRequest := httptest.NewRequest(http.MethodPut, "/responses/"+strconvTokenID(foreign.ID), strings.NewReader(`{"title":"Overwritten","content":"No"}`)).WithContext(ctxFor(&staff))
	updateRequest.Header.Set("Content-Type", "application/json")
	updateRequest = withSupportRouteID(updateRequest, strconvTokenID(foreign.ID))
	CannedResponseAPI(db, "update").ServeHTTP(update, updateRequest)
	if update.Code != http.StatusNotFound {
		t.Fatalf("foreign canned response update = %d %s", update.Code, update.Body.String())
	}
	remove := httptest.NewRecorder()
	removeRequest := withSupportRouteID(httptest.NewRequest(http.MethodDelete, "/responses/"+strconvTokenID(personalRow.ID), nil).WithContext(ctxFor(&staff)), strconvTokenID(personalRow.ID))
	CannedResponseAPI(db, "delete").ServeHTTP(remove, removeRequest)
	if remove.Code != http.StatusOK {
		t.Fatalf("owned canned response delete = %d %s", remove.Code, remove.Body.String())
	}
}

func TestSupportTicketDraftSaveUpdateAndSubmitOwnership(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:support-ticket-drafts?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Ticket{}, &model.TicketComment{}, &model.AuditLog{}, &model.Notification{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "draft-owner", Email: "draft-owner@example.test", PasswordHash: "unused", Role: model.RoleUser, IsActive: true}
	other := model.User{Username: "draft-other", Email: "draft-other@example.test", PasswordHash: "unused", Role: model.RoleUser, IsActive: true}
	for _, user := range []*model.User{&owner, &other} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	unauthenticated := httptest.NewRecorder()
	SaveTicketDraft(nil, db, true).ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodPost, "/tickets/drafts", strings.NewReader(`{"title":"No login"}`)))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated draft create = %d %s", unauthenticated.Code, unauthenticated.Body.String())
	}
	createRequest := supportHandlerRequest(http.MethodPost, "/tickets/drafts", `{"title":"","description":"","category":"", "priority":""}`, &owner, "")
	createRequest.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	SaveTicketDraft(nil, db, true).ServeHTTP(created, createRequest)
	if created.Code != http.StatusCreated {
		t.Fatalf("empty draft save = %d %s", created.Code, created.Body.String())
	}
	var draft model.Ticket
	if err := db.Where("user_id = ?", owner.ID).First(&draft).Error; err != nil || draft.Status != model.StatusDraft {
		t.Fatalf("created ticket draft = %+v, err=%v", draft, err)
	}
	update := func(user *model.User, body string) *httptest.ResponseRecorder {
		request := supportHandlerRequest(http.MethodPut, "/tickets/drafts/"+strconvTokenID(draft.ID), body, user, strconvTokenID(draft.ID))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		SaveTicketDraft(nil, db, false).ServeHTTP(response, request)
		return response
	}
	if response := update(&other, `{"title":"Foreign","description":"Should not be saved"}`); response.Code != http.StatusNotFound {
		t.Fatalf("foreign draft update = %d %s", response.Code, response.Body.String())
	}
	emptySubmit := httptest.NewRecorder()
	SubmitTicketDraft(nil, db).ServeHTTP(emptySubmit, supportHandlerRequest(http.MethodPost, "/tickets/drafts/"+strconvTokenID(draft.ID), "", &owner, strconvTokenID(draft.ID)))
	if emptySubmit.Code != http.StatusBadRequest {
		t.Fatalf("empty draft submission = %d %s", emptySubmit.Code, emptySubmit.Body.String())
	}
	if response := update(&owner, `{"title":"Image push fails","description":"The registry rejects the image push.","category":"technical-issue","priority":"high"}`); response.Code != http.StatusOK {
		t.Fatalf("owned draft update = %d %s", response.Code, response.Body.String())
	}
	submit := httptest.NewRecorder()
	SubmitTicketDraft(nil, db).ServeHTTP(submit, supportHandlerRequest(http.MethodPost, "/tickets/drafts/"+strconvTokenID(draft.ID), "", &owner, strconvTokenID(draft.ID)))
	if submit.Code != http.StatusOK {
		t.Fatalf("draft submission = %d %s", submit.Code, submit.Body.String())
	}
	if err := db.First(&draft, draft.ID).Error; err != nil || draft.Status != model.StatusOpen {
		t.Fatalf("submitted ticket status = %q, err=%v", draft.Status, err)
	}
}

func supportHandlerRequest(method, path, body string, user *model.User, id string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if user != nil {
		request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, user))
	}
	if id != "" {
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("id", id)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	}
	return request
}

func withSupportRouteID(request *http.Request, id string) *http.Request {
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
}

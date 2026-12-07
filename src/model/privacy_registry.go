package model

// PrivacyOwnershipEntry records where a subject-owned row lives and how a
// deletion handles it. Entries with Exemption set are deliberate boundaries,
// not rows that the account deletion worker may remove.
type PrivacyOwnershipEntry struct {
	Table         string
	Store         string
	OwnerColumn   string
	CleanupAction string
	Exemption     string
}

const (
	PrivacyStoreUsers  = "users"
	PrivacyStoreServer = "server"
)

// PrivacyOwnershipRegistry is the authoritative inventory for model-owned
// account data. External files are named explicitly by their cleanup action.
func PrivacyOwnershipRegistry() []PrivacyOwnershipEntry {
	return []PrivacyOwnershipEntry{
		{Table: "users", Store: PrivacyStoreUsers, OwnerColumn: "id", CleanupAction: "delete_user_row"},
		{Table: "user_preferences", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "user_consents", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "user_activations", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "email_verifications", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "password_resets", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "user_activities", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "user_sessions", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "user_deletions", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "totp_secrets", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "totp_enrollments", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "totp_recovery_keys", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "recovery_keys", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "recovery_acknowledgements", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "passkeys", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "webauthn_challenges", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "reauth_proofs", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "passkey_challenges", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "passkey_assertion_challenges", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "passkey_reauth_proofs", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "pending_passkeys", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "partial_sessions", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_user_type_rows"},
		{Table: "external_auth_transactions", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_completed_user_transactions"},
		{Table: "tokens", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "organization_members", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_membership_rows"},
		{Table: "stars", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "incus_operations", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "support_agent_profiles", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "support_canned_responses", Store: PrivacyStoreUsers, OwnerColumn: "owner_id", CleanupAction: "delete_personal_responses"},
		{Table: "support_chat_sessions", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_participant_rows"},
		{Table: "support_chat_messages", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "ticket_attachments", Store: PrivacyStoreUsers, OwnerColumn: "owner_id", CleanupAction: "delete_attachment_files"},
		{Table: "tickets", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_ticket_rows"},
		{Table: "ticket_comments", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_ticket_comment_rows"},
		{Table: "user_notifications", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "blob_uploads", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "issue_comments", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "breach_notifications", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_rows"},
		{Table: "registries", Store: PrivacyStoreUsers, OwnerColumn: "owner_id", CleanupAction: "delete_user_owned_registry_tree"},
		{Table: "privacy_subjects", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "delete_subject_mapping"},
		{Table: "privacy_data_requests", Store: PrivacyStoreUsers, OwnerColumn: "user_id", CleanupAction: "expire_terminal_request_metadata"},
		{Table: "privacy_deletion_outbox", Store: PrivacyStoreUsers, OwnerColumn: "request_id", CleanupAction: "drain_before_request_completion"},
		{Table: "audit_logs", Store: PrivacyStoreServer, OwnerColumn: "user_id", Exemption: "Append-only audit chain is retained with opaque subject references; it is not account content and never stores direct identifiers for user events."},
		{Table: "external_identities", Store: PrivacyStoreServer, OwnerColumn: "account_id", CleanupAction: "outbox:delete_external_identity_account_type_user"},
		{Table: "issues", Store: PrivacyStoreUsers, OwnerColumn: "author_id", CleanupAction: "anonymize_or_delete_owned_issue"},
		{Table: "support_articles", Store: PrivacyStoreUsers, OwnerColumn: "author_id", CleanupAction: "delete_authored_article"},
	}
}

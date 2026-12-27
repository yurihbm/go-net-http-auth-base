DROP POLICY IF EXISTS organization_invitations_isolation ON organization_invitations;

DROP POLICY IF EXISTS organization_members_isolation ON organization_members;

DROP POLICY IF EXISTS organizations_isolation ON organizations;

DROP FUNCTION IF EXISTS app_delete_expired_organization_invitations(int);

DROP FUNCTION IF EXISTS app_list_my_organization_invitations();

DROP FUNCTION IF EXISTS app_accept_organization_invitation(uuid);

DROP FUNCTION IF EXISTS app_user_email();

DROP FUNCTION IF EXISTS app_ensure_audit_logs_partition(date);

DROP FUNCTION IF EXISTS app_create_organization(text, uuid, uuid);

DROP FUNCTION IF EXISTS app_is_organization_member(uuid);

DROP FUNCTION IF EXISTS app_is_admin();

DROP FUNCTION IF EXISTS app_current_user();

-- app_runtime is a cluster-wide role that other databases of the same cluster
-- may use, so only its privileges in this database are removed.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_runtime') THEN
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM app_runtime;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE USAGE, SELECT ON SEQUENCES FROM app_runtime;
        REVOKE ALL ON ALL TABLES IN SCHEMA public FROM app_runtime;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM app_runtime;
        REVOKE USAGE ON SCHEMA public FROM app_runtime;
    END IF;
END
$$;

DROP TABLE IF EXISTS feature_flag_users;

DROP TRIGGER IF EXISTS update_feature_flags_updated_at ON feature_flags;

DROP TABLE IF EXISTS feature_flags;

DROP TABLE IF EXISTS audit_logs;

DROP TABLE IF EXISTS email_send_limits;

DROP TABLE IF EXISTS password_resets;

DROP TABLE IF EXISTS pending_signups;

DROP TYPE IF EXISTS pending_signup_kind;

DROP TABLE IF EXISTS session_challenges;

DROP TYPE IF EXISTS session_challenge_purpose;

DROP TABLE IF EXISTS user_sessions;

DROP TABLE IF EXISTS user_oauth_providers;

DROP TYPE IF EXISTS oauth_provider;

DROP TRIGGER IF EXISTS update_organization_members_updated_at ON organization_members;

DROP TABLE IF EXISTS organization_invitations;

DROP TABLE IF EXISTS organization_members;

DROP TRIGGER IF EXISTS update_organizations_updated_at ON organizations;

DROP TABLE IF EXISTS organizations;

DROP TYPE IF EXISTS organization_role;

DROP TRIGGER IF EXISTS update_users_updated_at ON users;

DROP FUNCTION IF EXISTS update_updated_at_column;

DROP TABLE IF EXISTS users;

DROP TYPE IF EXISTS user_role;

DROP EXTENSION IF EXISTS "pgcrypto";


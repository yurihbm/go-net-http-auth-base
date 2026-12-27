CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TYPE user_role AS ENUM (
    'admin',
    'user'
);

CREATE TABLE users (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    name text NOT NULL,
    email text NOT NULL,
    password_hash text,
    role user_role NOT NULL DEFAULT 'user',
    email_version int NOT NULL DEFAULT 0,
    email_changed_at timestamptz,
    step_up_failures int NOT NULL DEFAULT 0,
    step_up_failures_window_start timestamptz,
    previous_email text,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL
);

CREATE UNIQUE INDEX users_email_lower_key ON users (lower(email));
CREATE INDEX idx_users_previous_email_lower ON users (lower(previous_email)) WHERE previous_email IS NOT NULL;
CREATE INDEX idx_users_email_lower_prefix ON users (lower(email) text_pattern_ops);
CREATE INDEX idx_users_name_lower_prefix ON users (lower(name) text_pattern_ops);

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS trigger
AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$
LANGUAGE 'plpgsql';

CREATE TRIGGER update_users_updated_at
BEFORE UPDATE ON users
FOR EACH ROW
EXECUTE PROCEDURE update_updated_at_column();

CREATE TYPE organization_role AS ENUM (
    'owner',
    'editor',
    'viewer'
);

CREATE TABLE organizations (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    name text NOT NULL,
    personal_owner_uuid uuid UNIQUE REFERENCES users (uuid) ON DELETE CASCADE,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL
);

CREATE TRIGGER update_organizations_updated_at
BEFORE UPDATE ON organizations
FOR EACH ROW
EXECUTE PROCEDURE update_updated_at_column();

CREATE TABLE organization_members (
    organization_uuid uuid NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    user_uuid uuid NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    role organization_role NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    PRIMARY KEY (organization_uuid, user_uuid)
);

CREATE INDEX idx_organization_members_user ON organization_members (user_uuid, organization_uuid);

CREATE TRIGGER update_organization_members_updated_at
BEFORE UPDATE ON organization_members
FOR EACH ROW
EXECUTE PROCEDURE update_updated_at_column();

CREATE TABLE organization_invitations (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    organization_uuid uuid NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    email text NOT NULL,
    role organization_role NOT NULL CHECK (role <> 'owner'),
    invited_by_uuid uuid REFERENCES users (uuid) ON DELETE SET NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL
);

CREATE UNIQUE INDEX idx_organization_invitations_organization_email ON organization_invitations (organization_uuid, lower(email));

CREATE INDEX idx_organization_invitations_email ON organization_invitations (lower(email));

CREATE INDEX idx_organization_invitations_expires_at ON organization_invitations (expires_at);

CREATE TYPE oauth_provider AS ENUM (
    'google',
    'microsoft',
    'github'
);

CREATE TABLE user_oauth_providers (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    user_uuid uuid REFERENCES users (uuid) ON DELETE CASCADE,
    provider oauth_provider NOT NULL,
    provider_user_id text NOT NULL,
    provider_email text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX idx_user_oauth_providers_user_created ON user_oauth_providers (user_uuid, created_at);

CREATE TABLE user_sessions (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    user_uuid uuid NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    current_jti text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    last_used_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    step_up_until timestamptz,
    step_up_failures int NOT NULL DEFAULT 0
);

CREATE INDEX idx_user_sessions_user_last_used ON user_sessions (user_uuid, last_used_at);

CREATE INDEX idx_user_sessions_expires_at ON user_sessions (expires_at);

CREATE INDEX idx_user_sessions_last_used_at ON user_sessions (last_used_at);

CREATE TYPE session_challenge_purpose AS ENUM (
    'step_up',
    'email_change'
);

CREATE TABLE session_challenges (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    user_uuid uuid NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    session_uuid uuid NOT NULL REFERENCES user_sessions (uuid) ON DELETE CASCADE,
    purpose session_challenge_purpose NOT NULL,
    new_email text,
    email_version int,
    code_hash text NOT NULL,
    attempts int NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    UNIQUE (session_uuid, purpose),
    CONSTRAINT session_challenges_purpose_fields CHECK (
        (purpose = 'step_up' AND new_email IS NULL AND email_version IS NULL)
        OR (purpose = 'email_change' AND new_email IS NOT NULL AND email_version IS NOT NULL)
    )
);

CREATE INDEX idx_session_challenges_user ON session_challenges (user_uuid);

CREATE INDEX idx_session_challenges_expires_at ON session_challenges (expires_at);

CREATE TYPE pending_signup_kind AS ENUM (
    'credentials',
    'oauth'
);

CREATE TABLE pending_signups (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    kind pending_signup_kind NOT NULL,
    name text NOT NULL,
    email text NOT NULL,
    password_hash text,
    provider oauth_provider,
    provider_user_id text,
    code_hash text NOT NULL,
    attempts int NOT NULL DEFAULT 0,
    code_expires_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pending_signups_kind_fields CHECK (
        (kind = 'credentials' AND password_hash IS NOT NULL AND provider IS NULL AND provider_user_id IS NULL)
        OR (kind = 'oauth' AND password_hash IS NULL AND provider IS NOT NULL AND provider_user_id IS NOT NULL)
    )
);

CREATE INDEX idx_pending_signups_expires_at ON pending_signups (expires_at);

CREATE TABLE password_resets (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    user_uuid uuid NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    email text NOT NULL,
    email_version int NOT NULL,
    code_hash text NOT NULL,
    attempts int NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL
);

CREATE INDEX idx_password_resets_expires_at ON password_resets (expires_at);

CREATE INDEX idx_password_resets_user ON password_resets (user_uuid);

CREATE TABLE email_send_limits (
    email text NOT NULL PRIMARY KEY,
    window_start timestamptz DEFAULT now() NOT NULL,
    sends int NOT NULL DEFAULT 0,
    last_sent_at timestamptz,
    failures int NOT NULL DEFAULT 0,
    failures_window_start timestamptz
);

CREATE INDEX idx_email_send_limits_window_start ON email_send_limits (window_start);

CREATE TABLE audit_logs (
    uuid uuid DEFAULT uuidv7() NOT NULL,
    actor_uuid UUID, -- Nullable for system actions or anonymous users
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_uuid TEXT NOT NULL,
    request_uuid UUID NOT NULL,
    changes JSONB, -- Old and New values
    status TEXT NOT NULL,
    failure_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Including partition key in Primary Key is required for partitioned tables
    PRIMARY KEY (uuid, created_at)
) PARTITION BY RANGE (created_at);

-- Create default partition to catch any data that doesn't fit into specific partitions
-- This is crucial for fallback if the partition manager fails or for past data
CREATE TABLE audit_logs_default PARTITION OF audit_logs DEFAULT;

-- Index on request_uuid for correlation lookups
CREATE INDEX idx_audit_logs_request ON audit_logs(request_uuid);

-- Index on resource_uuid and type for finding history of an object
CREATE INDEX idx_audit_logs_resource ON audit_logs(resource_type, resource_uuid);

-- Index on actor_uuid
CREATE INDEX idx_audit_logs_actor ON audit_logs(actor_uuid);

CREATE TABLE feature_flags (
    uuid uuid DEFAULT uuidv7() NOT NULL PRIMARY KEY,
    key text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    enabled_globally boolean NOT NULL DEFAULT false,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL
);

CREATE TRIGGER update_feature_flags_updated_at
BEFORE UPDATE ON feature_flags
FOR EACH ROW
EXECUTE PROCEDURE update_updated_at_column();

CREATE TABLE feature_flag_users (
    flag_uuid uuid NOT NULL REFERENCES feature_flags (uuid) ON DELETE CASCADE,
    user_uuid uuid NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    created_at timestamptz DEFAULT now() NOT NULL,
    PRIMARY KEY (flag_uuid, user_uuid)
);

CREATE INDEX idx_feature_flag_users_user ON feature_flag_users (user_uuid);

-- Row-level security (ADR-019). The API connects as a login role that is a
-- member of app_runtime: never the owner of these tables, never a superuser and
-- without BYPASSRLS, so the policies below always apply to it. Functions marked
-- SECURITY DEFINER run as the schema owner, which bypasses the policies (they
-- are enabled without FORCE), so they can check memberships without recursion.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_runtime') THEN
        CREATE ROLE app_runtime NOLOGIN NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_runtime;

-- The user of the current transaction, set by the API with
-- set_config('app.user_uuid', <uuid>, true). NULL when no user is set.
CREATE FUNCTION app_current_user()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
    SELECT nullif(current_setting('app.user_uuid', true), '')::uuid
$$;

-- Admins are read from users.role, not from the access token, so a demotion
-- applies immediately.
CREATE FUNCTION app_is_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM users WHERE uuid = app_current_user() AND role = 'admin'
    )
$$;

CREATE FUNCTION app_is_organization_member(organization uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM organization_members
        WHERE organization_uuid = organization AND user_uuid = app_current_user()
    )
$$;

-- Creates an organization and its first owner in one statement. The policies
-- would reject both rows on their own: the organization is not readable before
-- the membership exists, and the membership needs an existing member. Only the
-- current user can be the owner, and a personal organization belongs to them.
CREATE FUNCTION app_create_organization(organization_name text, personal_owner uuid, owner uuid)
RETURNS organizations
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    created organizations;
BEGIN
    IF owner IS NULL OR owner IS DISTINCT FROM app_current_user() THEN
        RAISE EXCEPTION 'the owner must be the current user' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF personal_owner IS NOT NULL AND personal_owner IS DISTINCT FROM owner THEN
        RAISE EXCEPTION 'a personal organization belongs to its owner' USING ERRCODE = 'insufficient_privilege';
    END IF;

    INSERT INTO organizations (name, personal_owner_uuid)
        VALUES (organization_name, personal_owner)
    RETURNING * INTO created;

    INSERT INTO organization_members (organization_uuid, user_uuid, role)
        VALUES (created.uuid, owner, 'owner');

    RETURN created;
END
$$;

CREATE FUNCTION app_user_email()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT lower(email) FROM users WHERE uuid = app_current_user()
$$;

-- The invitee is not a member yet, so the policies would reject the new
-- membership. Only the current user can accept, and only a pending invitation
-- sent to their email; the invitation is consumed in the same statement.
CREATE FUNCTION app_accept_organization_invitation(invitation uuid)
RETURNS organization_members
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    accepted organization_invitations;
    member organization_members;
BEGIN
    DELETE FROM organization_invitations
    WHERE uuid = invitation
        AND lower(email) = app_user_email()
        AND expires_at > now()
    RETURNING * INTO accepted;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'invitation not found' USING ERRCODE = 'no_data_found';
    END IF;

    INSERT INTO organization_members (organization_uuid, user_uuid, role)
        VALUES (accepted.organization_uuid, app_current_user(), accepted.role)
    RETURNING * INTO member;

    RETURN member;
END
$$;

-- The invitee cannot read the organization before accepting, so the pending
-- invitations of the current user come with the organization name from here.
CREATE FUNCTION app_list_my_organization_invitations()
RETURNS TABLE (
    uuid uuid,
    organization_uuid uuid,
    organization_name text,
    email text,
    role organization_role,
    invited_by_uuid uuid,
    expires_at timestamptz,
    created_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT i.uuid, i.organization_uuid, o.name, i.email, i.role, i.invited_by_uuid, i.expires_at, i.created_at
    FROM organization_invitations i
    JOIN organizations o ON o.uuid = i.organization_uuid
    WHERE lower(i.email) = app_user_email() AND i.expires_at > now()
    ORDER BY i.uuid DESC
$$;

-- The sweeper runs without a current user, so row-level security would hide
-- every invitation.
CREATE FUNCTION app_delete_expired_organization_invitations(batch_size int)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    deleted bigint;
BEGIN
    DELETE FROM organization_invitations
    WHERE uuid IN (
        SELECT i.uuid FROM organization_invitations i WHERE i.expires_at < now() LIMIT batch_size
    );
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END
$$;

-- Audit log partitions are created at runtime by a role that cannot create tables.
CREATE FUNCTION app_ensure_audit_logs_partition(month date)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    start_date date := date_trunc('month', month)::date;
    end_date date := (date_trunc('month', month) + interval '1 month')::date;
    partition_name text := 'audit_logs_' || to_char(date_trunc('month', month), 'YYYY_MM');
BEGIN
    -- Check-then-create is not atomic across API instances. The key is arbitrary and only
    -- has to be unique among the database's advisory locks (see expiredRecordsSweepLockID).
    PERFORM pg_advisory_xact_lock(8374928374);
    IF to_regclass(partition_name) IS NULL THEN
        EXECUTE format('CREATE TABLE %I PARTITION OF audit_logs FOR VALUES FROM (%L) TO (%L)', partition_name, start_date, end_date);
    END IF;
END
$$;

REVOKE EXECUTE ON FUNCTION app_is_admin() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_is_organization_member(uuid) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_create_organization(text, uuid, uuid) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_ensure_audit_logs_partition(date) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_user_email() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_accept_organization_invitation(uuid) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_list_my_organization_invitations() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_delete_expired_organization_invitations(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_is_admin() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_is_organization_member(uuid) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_create_organization(text, uuid, uuid) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_ensure_audit_logs_partition(date) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_user_email() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_accept_organization_invitation(uuid) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_list_my_organization_invitations() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_delete_expired_organization_invitations(int) TO app_runtime;

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;

CREATE POLICY organizations_isolation ON organizations
    USING ((SELECT app_is_admin()) OR app_is_organization_member(uuid))
    WITH CHECK ((SELECT app_is_admin()) OR app_is_organization_member(uuid));

ALTER TABLE organization_members ENABLE ROW LEVEL SECURITY;

CREATE POLICY organization_members_isolation ON organization_members
    USING ((SELECT app_is_admin()) OR app_is_organization_member(organization_uuid))
    WITH CHECK ((SELECT app_is_admin()) OR app_is_organization_member(organization_uuid));

ALTER TABLE organization_invitations ENABLE ROW LEVEL SECURITY;

-- The invitee reads and declines (deletes) the invitations sent to their email,
-- but only members (and admins) write them.
CREATE POLICY organization_invitations_isolation ON organization_invitations
    USING ((SELECT app_is_admin()) OR app_is_organization_member(organization_uuid) OR lower(email) = (SELECT app_user_email()))
    WITH CHECK ((SELECT app_is_admin()) OR app_is_organization_member(organization_uuid));

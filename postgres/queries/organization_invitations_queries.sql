-- name: UpsertOrganizationInvitation :one
INSERT INTO organization_invitations (organization_uuid, email, role, invited_by_uuid, expires_at)
    VALUES (@organization_uuid, @email, @role, @invited_by_uuid, @expires_at)
ON CONFLICT (organization_uuid, lower(email))
    DO UPDATE SET
        email = EXCLUDED.email,
        role = EXCLUDED.role,
        invited_by_uuid = EXCLUDED.invited_by_uuid,
        expires_at = EXCLUDED.expires_at,
        created_at = now()
    RETURNING
        *;

-- name: ListOrganizationInvitations :many
SELECT
    *
FROM
    organization_invitations
WHERE
    organization_uuid = @organization_uuid
    AND expires_at > now()
    AND (sqlc.narg(cursor)::uuid IS NULL
        OR uuid < sqlc.narg(cursor))
ORDER BY
    uuid DESC
LIMIT @page_size;

-- name: CountOrganizationInvitations :one
SELECT
    COUNT(*)
FROM
    organization_invitations
WHERE
    organization_uuid = @organization_uuid
    AND expires_at > now();

-- name: DeleteOrganizationInvitation :execrows
DELETE FROM organization_invitations
WHERE uuid = @uuid
    AND organization_uuid = @organization_uuid;

-- name: ListMyOrganizationInvitations :many
SELECT
    i.uuid::uuid AS uuid,
    i.organization_uuid::uuid AS organization_uuid,
    i.organization_name::text AS organization_name,
    i.email::text AS email,
    i.role::organization_role AS role,
    i.invited_by_uuid::uuid AS invited_by_uuid,
    i.expires_at::timestamptz AS expires_at,
    i.created_at::timestamptz AS created_at
FROM
    app_list_my_organization_invitations() i;

-- name: AcceptOrganizationInvitation :one
SELECT
    *
FROM
    app_accept_organization_invitation(@invitation_uuid::uuid);

-- name: DeclineOrganizationInvitation :execrows
DELETE FROM organization_invitations
WHERE uuid = @uuid
    AND lower(email) = app_user_email();

-- name: DeleteExpiredOrganizationInvitationsBatch :one
SELECT
    app_delete_expired_organization_invitations(sqlc.arg(batch_size)::int)::bigint;

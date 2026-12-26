-- name: CreateOrganizationWithOwner :one
SELECT
    *
FROM
    app_create_organization(@name::text, sqlc.narg(personal_owner_uuid)::uuid, @owner_uuid::uuid);

-- name: GetPersonalOrganizationByOwner :one
SELECT
    *
FROM
    organizations
WHERE
    personal_owner_uuid = @owner_uuid;

-- name: AddOrganizationMember :one
INSERT INTO organization_members (organization_uuid, user_uuid, role)
    VALUES (@organization_uuid, @user_uuid, @role)
RETURNING
    *;

-- name: GetOrganizationMember :one
SELECT
    *
FROM
    organization_members
WHERE
    organization_uuid = @organization_uuid
    AND user_uuid = @user_uuid;

-- name: LockSharedOrganizationsByOwner :exec
SELECT
    o.uuid
FROM
    organizations o
    JOIN organization_members m ON m.organization_uuid = o.uuid
WHERE
    m.user_uuid = @user_uuid
    AND m.role = 'owner'
    AND o.personal_owner_uuid IS NULL
ORDER BY
    o.uuid
FOR UPDATE
    OF o;

-- name: IsSoleOwnerOfOrganizationWithMembers :one
SELECT
    EXISTS (
        SELECT
            1
        FROM
            organization_members m
            JOIN organizations o ON o.uuid = m.organization_uuid
        WHERE
            m.user_uuid = @user_uuid
            AND m.role = 'owner'
            AND o.personal_owner_uuid IS NULL
            AND NOT EXISTS (
                SELECT
                    1
                FROM
                    organization_members other_owner
                WHERE
                    other_owner.organization_uuid = m.organization_uuid
                    AND other_owner.role = 'owner'
                    AND other_owner.user_uuid <> @user_uuid)
            AND EXISTS (
                SELECT
                    1
                FROM
                    organization_members other_member
                WHERE
                    other_member.organization_uuid = m.organization_uuid
                    AND other_member.user_uuid <> @user_uuid));

-- name: DeleteSharedOrganizationsWithOnlyMember :exec
DELETE FROM organizations o
WHERE o.personal_owner_uuid IS NULL
    AND EXISTS (
        SELECT
            1
        FROM
            organization_members m
        WHERE
            m.organization_uuid = o.uuid
            AND m.user_uuid = @user_uuid)
    AND NOT EXISTS (
        SELECT
            1
        FROM
            organization_members m
        WHERE
            m.organization_uuid = o.uuid
            AND m.user_uuid <> @user_uuid);

-- name: GetOrganizationByUUID :one
SELECT
    *
FROM
    organizations
WHERE
    uuid = @uuid;

-- name: LockOrganizationByUUID :one
SELECT
    *
FROM
    organizations
WHERE
    uuid = @uuid
FOR UPDATE;

-- name: UpdateOrganization :one
UPDATE
    organizations
SET
    name = COALESCE(sqlc.narg(name), name)
WHERE
    uuid = @uuid
RETURNING
    *;

-- name: DeleteOrganization :execrows
DELETE FROM organizations
WHERE uuid = @uuid;

-- name: ListOrganizations :many
SELECT
    *
FROM
    organizations
WHERE (sqlc.narg(cursor)::uuid IS NULL
    OR uuid < sqlc.narg(cursor))
ORDER BY
    uuid DESC
LIMIT @page_size;

-- name: CountOrganizations :one
SELECT
    COUNT(*)
FROM
    organizations;

-- name: ListOrganizationsForUser :many
SELECT
    sqlc.embed(o),
    m.role
FROM
    organizations o
    JOIN organization_members m ON m.organization_uuid = o.uuid
WHERE
    m.user_uuid = @user_uuid
    AND (sqlc.narg(cursor)::uuid IS NULL
        OR o.uuid < sqlc.narg(cursor))
ORDER BY
    o.uuid DESC
LIMIT @page_size;

-- name: CountOrganizationsForUser :one
SELECT
    COUNT(*)
FROM
    organization_members
WHERE
    user_uuid = @user_uuid;

-- name: ListOrganizationMembers :many
SELECT
    sqlc.embed(m),
    u.name,
    u.email
FROM
    organization_members m
    JOIN users u ON u.uuid = m.user_uuid
WHERE
    m.organization_uuid = @organization_uuid
    AND (sqlc.narg(cursor)::uuid IS NULL
        OR m.user_uuid < sqlc.narg(cursor))
ORDER BY
    m.user_uuid DESC
LIMIT @page_size;

-- name: CountOrganizationMembers :one
SELECT
    COUNT(*)
FROM
    organization_members
WHERE
    organization_uuid = @organization_uuid;

-- name: UpdateOrganizationMemberRole :one
UPDATE
    organization_members
SET
    role = @role
WHERE
    organization_uuid = @organization_uuid
    AND user_uuid = @user_uuid
RETURNING
    *;

-- name: RemoveOrganizationMember :execrows
DELETE FROM organization_members
WHERE organization_uuid = @organization_uuid
    AND user_uuid = @user_uuid;

-- name: CountOrganizationOwners :one
SELECT
    COUNT(*)
FROM
    organization_members
WHERE
    organization_uuid = @organization_uuid
    AND role = 'owner';

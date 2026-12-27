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

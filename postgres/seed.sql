-- Data for a database that was just emptied: a deploy with RESET_DB runs it
-- after the migrations (docs/DEPLOY.md), as the schema owner. Add the sample
-- data of your project here.
--
-- The admin comes from SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD, and none is
-- created without both. It gets what signing up creates: the user, a personal
-- organization and its membership. The values are sent as parameters, so the
-- server does not log them with a failed statement.
\set email ''
\set password ''
\getenv email SEED_ADMIN_EMAIL
\getenv password SEED_ADMIN_PASSWORD

WITH admin AS (
    INSERT INTO users (name, email, password_hash, role)
    SELECT 'Admin', $1::text, crypt($2::text, gen_salt('bf', 10)), 'admin'
    WHERE $1::text <> '' AND $2::text <> ''
    RETURNING uuid, name
), organization AS (
    INSERT INTO organizations (name, personal_owner_uuid)
    SELECT name, uuid FROM admin
    RETURNING uuid, personal_owner_uuid
)
INSERT INTO organization_members (organization_uuid, user_uuid, role)
SELECT uuid, personal_owner_uuid, 'owner' FROM organization
\bind :email :password \g

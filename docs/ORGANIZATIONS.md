# Organizations

Every user belongs to organizations; data of projects built on this template belongs to an organization. The decisions are in [ADR-018](adr/ADR-018-organizations.md) (model) and [ADR-019](adr/ADR-019-row-level-security.md) (row-level security). Error keys are in [ERRORS.md](ERRORS.md), audit actions in [AUDIT.md](AUDIT.md).

## Model

- **Personal organization.** Created with every account (`UsersService.Create`/`CreateOAuth`, same transaction), with the user as its only `owner`. It can be renamed, never has other members (`409 organizations.personal.members`) and is deleted only with the account (`409 organizations.personal.delete`).
- **Shared organizations.** Created by any user (`POST /organizations`), who becomes the `owner`.
- **Roles** (`domain.OrganizationRole`):

  | Role | Organization (name, members, roles, deletion) | Entities of the organization |
  | --- | --- | --- |
  | `owner` | manage | read and write |
  | `editor` | read | read and write |
  | `viewer` | read | read |

- **Owners.** An organization may have several owners and never has none: demoting, removing or the leaving of the last owner is `409 organizations.members.lastOwner`. Ownership is transferred by promoting another member to `owner` and then demoting oneself. Member changes lock the organization row (`OrganizationsRepository.LockByUUID` inside `WithinTx`), so two owners leaving at once cannot both succeed. Account deletion first locks the user row, so no membership can be added while it runs, and then every shared organization the user is a member of (`LockSharedByMember`, in UUID order so two deletions cannot deadlock), so it cannot run alongside another owner leaving or deleting their account, or the user being promoted.
- **App admins** (`users.role = 'admin'`) read and manage every organization without being members; `domain.OrganizationAccess.Admin` is `true` for them.
- **Account deletion** is refused while the user is the only owner of a shared organization with other members (`409 users.delete.soleOrganizationOwner`, see [AUTH.md](AUTH.md)).
- **Isolation.** Row-level security hides the organizations (and their rows) the caller is not a member of; a non-member gets `404 organizations.notFound`, never `403`, so the response does not reveal that the organization exists. The organization role is checked in `OrganizationsService`, not by the database.

## Activation

The schema, the personal organization and `OrganizationMiddleware` always exist. `ORGANIZATIONS_ENABLED=true` registers the management routes below (`OrganizationsFactory` in `internal/factories/handler.go`); without it they answer `404`, and a project without shared organizations works on the personal organization alone.

## Routes

All routes need the `access_token` cookie.

| Route | Who | Notes |
| --- | --- | --- |
| `GET /users/me/organizations` | any user | The caller's organizations with the caller's `role`, paginated (`cursor`, `limit`) |
| `GET /organizations` | admin | Every organization, paginated |
| `POST /organizations` | any user | Creates a shared organization; the caller becomes `owner` |
| `GET /organizations/{organizationUUID}` | member, admin | |
| `PATCH /organizations/{organizationUUID}` | owner, admin | Renames (the personal organization too) |
| `DELETE /organizations/{organizationUUID}` | owner, admin | Needs a recent step-up; not the personal organization |
| `GET /organizations/{organizationUUID}/members` | member, admin | Members with `name` and `email`, paginated |
| `PATCH /organizations/{organizationUUID}/members/{userUUID}` | owner, admin | Changes the role |
| `DELETE /organizations/{organizationUUID}/members/{userUUID}` | owner, admin, or the member itself (leave) | |
| `POST /organizations/{organizationUUID}/invitations` | owner, admin | Invites an email as `editor` or `viewer` |
| `GET /organizations/{organizationUUID}/invitations` | owner, admin | Pending invitations, paginated |
| `DELETE /organizations/{organizationUUID}/invitations/{invitationUUID}` | owner, admin | Revokes an invitation |
| `GET /users/me/organization-invitations` | any user | Pending invitations sent to the caller's email, with the organization name |
| `POST /organizations/invitations/{invitationUUID}/accept` | the invitee | Joins with the invited role |
| `POST /organizations/invitations/{invitationUUID}/decline` | the invitee | Deletes the invitation |

Mutations are written to the audit log (`ORGANIZATION_*` actions).

## Invitations

- An owner (or admin) invites an email with the `editor` or `viewer` role; owners are promoted after they join. The personal organization accepts no invitations (`409 organizations.personal.members`).
- The invitation lives 7 days (`domain.OrganizationInvitationTTL`); the `ExpiredRecordsSweeper` deletes it afterwards. Inviting the same email again (case-insensitive) replaces the invitation with the new role and a new expiry.
- The email links to `ORGANIZATION_INVITATION_URL` and carries no secret: accounts are always verified (ADR-008), so the invitee proves the address by signing in. If sending fails, the invitation is deleted (`500 organizations.invitations.sendFailed`). Sends to one address are limited like the other emails (`429`), with their own key (`organization-invitation:<email>` in `email_send_limits`), so an invitation never delays the invitee's sign-up code.
- The invitee lists, accepts or declines the invitations sent to their current email. Accepting consumes the invitation and adds the membership in one statement (`app_accept_organization_invitation`, ADR-019); an expired invitation or one sent to another email is `404 organizations.invitations.notFound`, and a current member gets `409 organizations.members.conflict`.
- **Sign-up through an invitation.** A person without an account signs up as usual. The front end remembers that the sign-up started from an invitation (for example in a cookie) and, once signed in, opens the page that calls `GET /users/me/organization-invitations`.

## Organization-Scoped Entities

The `/organizations/{organizationUUID}` prefix is only for managing an organization. Routes of entities that belong to an organization (projects, invoices, ...) never carry it: the client sends the **`X-Organization-ID`** header with the active organization, and without the header the request uses the caller's personal organization. A front end without shared organizations never sends it.

To add such an entity:

1. **Schema.** Add `organization_uuid uuid NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE`, an index starting with it, and row-level security with the isolation policy (mandatory, ADR-019):

   ```sql
   ALTER TABLE projects ENABLE ROW LEVEL SECURITY;

   CREATE POLICY projects_isolation ON projects
       USING ((SELECT app_is_admin()) OR app_is_organization_member(organization_uuid))
       WITH CHECK ((SELECT app_is_admin()) OR app_is_organization_member(organization_uuid));
   ```

2. **Repository.** Build it on `repositories.NewScopedDB(pool)` and filter every query by `organization_uuid` as well; the policy is the safety net, not the filter.
3. **Routes.** Wrap the handlers with `deps.OrganizationMiddleware` after `AuthMiddleware`: `authMiddleware.Use(organizationMiddleware.Use(handler))`. The middleware validates the header (`400 organizations.header.invalid`), resolves the access with `OrganizationsService.ResolveAccess` (`404 organizations.notFound` for non-members) and stores a `domain.OrganizationAccess` in the context.
4. **Handler and service.** Read it with `domain.OrganizationAccessFromContext(r.Context())` and pass it to the service, which uses `access.OrganizationUUID` for every query and checks writes with `access.CanEdit()` (owner, editor or admin); reads need only the access itself. Management actions of the organization use `access.CanManage()`.
5. **CORS.** `X-Organization-ID` is already in the allowed request headers (`CORSFactory`).

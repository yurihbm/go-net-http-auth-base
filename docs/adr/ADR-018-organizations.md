# ADR-018: Organizations

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

Projects created from this template need multi-tenancy: data belongs to a group
of users, and each member has a different level of access to it. Some projects
want shared workspaces from day one; others want none and must not pay for the
concept in their UI or API.

The alternatives considered were:

- **no tenancy in the template**, leaving each project to add it; every project
  would then migrate its data to a tenant column later, which is the expensive
  part;
- **tenancy only for projects that opt in**, with entities owned by a user or by
  an organization; every query and authorization rule would need two branches;
- **every user always belongs to a personal organization**, and entities always
  belong to an organization; projects that do not want shared workspaces never
  expose them.

## Decision

- Two tables: `organizations` (`name`, `personal_owner_uuid`) and
  `organization_members` (primary key `(organization_uuid, user_uuid)`, `role`
  of the `organization_role` enum: `owner`, `editor`, `viewer`). Both cascade
  from users and organizations.
- **Personal organization.** Creating a user creates, in the same transaction,
  a personal organization (`personal_owner_uuid` = the user, unique, so one per
  user) with the user as its only `owner`. It can be renamed, never has other
  members or invitations (like a personal account on Vercel), its owner cannot
  change, and it is deleted only with the account (cascade).
- **Shared organizations.** Any user can create one and becomes its `owner`.
  Roles:
  - `owner`: manages the organization (name, members, roles, invitations,
    deletion) and its entities;
  - `editor`: changes the organization's entities, nothing of the
    organization itself;
  - `viewer`: reads the organization's entities.

  An organization may have several owners and never has none: the last owner
  cannot be removed, demoted or leave. Ownership is transferred by promoting
  another member to `owner` and then demoting oneself.
- **App admins** (`users.role = 'admin'`) can read and manage every
  organization; these actions are written to the audit log.
- **Account deletion** is refused (`409 users.delete.soleOrganizationOwner`)
  while the user is the only owner of a shared organization with other
  members. Otherwise one transaction deletes the shared organizations where the
  user is the only member, then the user; the personal organization and the
  other memberships go by cascade.
- **Invitations** are stored on the server for 7 days: an owner invites an
  email with the `editor` or `viewer` role, the email only notifies (no secret
  in the link), and an authenticated user whose verified email matches accepts
  or declines it. Accounts are always verified (ADR-008), so no extra code is
  needed; a person without an account signs up first and then sees the
  invitation. Inviting the same email again replaces the invitation, and the
  sends to one address are limited like the other emails, in a bucket of
  their own so an invitation never delays the invitee's sign-up code.
- **Activation.** The schema and the personal organization always exist. The
  routes that manage organizations, members and invitations are registered
  only with `ORGANIZATIONS_ENABLED=true`.
- **Active organization of a request.** Routes of entities scoped to an
  organization do not carry it in the path: the client sends the
  `X-Organization-ID` header, and without it the request uses the caller's
  personal organization. Only the routes that manage an organization itself
  use `/organizations/{organizationUUID}`. A project without shared
  organizations never sends the header and works unchanged.
- Membership is read from the database on each request that needs it, never
  stored in the access token, so removals and role changes apply immediately.

## Consequences

- Projects get tenancy without a later data migration, and the same code
  serves projects with and without shared organizations.
- Every new account writes two more rows, and every entity scoped to an
  organization needs an `organization_uuid` column and a membership check.
- Requests on scoped entities cost one membership lookup.
- Deleting an account may require the user to hand over ownership first.
- The personal organization cannot be used to collaborate; users who want to
  share create a shared organization.

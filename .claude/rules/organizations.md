---
paths:
  - "internal/services/organizations_service*.go"
  - "internal/controllers/organizations_controller*.go"
  - "internal/repositories/organizations_repository*.go"
  - "internal/middlewares/organization_middleware*.go"
  - "internal/domain/organizations*.go"
  - "internal/*/organization_invitations*.go"
  - "internal/factories/organizations_factory.go"
  - "internal/tests/e2e/organizations_flow_test.go"
  - "postgres/queries/organizations_queries.sql"
  - "postgres/queries/organization_invitations_queries.sql"
  - "internal/tests/e2e/organization_invitations_flow_test.go"
---

# Organizations

The model, routes and the guide for organization-scoped entities are in `docs/ORGANIZATIONS.md` (decisions: ADR-018, ADR-019). Read it before changing organizations or adding an entity that belongs to an organization, and update it in the same change.

Invariants to keep:

- Name: always `organizations` in full (routes, tables, files, error keys `organizations.*`, audit actions `ORGANIZATION_*`, env vars), never `orgs`.
- Active organization: entity routes never take `/organizations/{organizationUUID}`; they sit behind `authMiddleware.Use(organizationMiddleware.Use(handler))` and read `domain.OrganizationAccessFromContext`. The `X-Organization-ID` header selects the organization, its absence selects the personal one. The prefix is only for managing an organization itself.
- Authorization: row-level security isolates organizations (member or admin); roles are checked in services with `OrganizationAccess.CanEdit` (entities) and `CanManage` (the organization). A non-member gets `404 organizations.notFound`, a member without the role `403 organizations.forbidden`.
- Personal organization: one per user, created with the user, only its owner as member, deleted only with the account.
- Owners: never zero. Member changes run in `WithinTx` after `LockByUUID` on the organization row, then check `CountOwners` before demoting or removing an owner. Account deletion runs `UsersRepository.LockByUUID` (no new memberships) and then `LockSharedByMember` in its transaction before `IsSoleOwnerWithMembers`.
- Invitations: only `editor` or `viewer`, never on the personal organization; the email carries no secret, a failed send deletes the invitation, and only the invitee (by verified email) accepts or declines through the `SECURITY DEFINER` functions and policy of ADR-019.
- Activation: `ORGANIZATIONS_ENABLED` only registers the management and invitation routes; the schema, the personal organization and `OrganizationMiddleware` exist either way.

# Identity-19: No permanent Global Administrator role for day-to-day admins

Checks that only the emergency accounts have a permanent Global Administrator assignment.

**Norm:** Microsoft Learn (PIM deployment plan) says: "Keep zero permanently active assignments for roles other than your emergency access accounts." The Zero Trust Assessment (test 21815) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.3.1) ask for the same.

**What counts**
- Permanent Global Administrator assignments, without the confirmed emergency accounts.
- Without confirmed emergency accounts the result is Skipped, because an unconfirmed set is different from an empty set.
- Without any permanent assignment there is nothing to confirm.

`MP.CA.Inv.Identity-09` counts every person with Global Administrator, permanent and eligible, against Microsoft's fewer than five.

**How to read the result**
- **Passed:** No user has a permanent Global Administrator assignment, or only the configured emergency accounts have one. A service principal with a permanent assignment does not change the result; the finding names how many there are.
- **Failed:** At least one user who is not an emergency account has a permanent Global Administrator assignment (assignment type Assigned, no end date). The table lists each of them. The finding adds a line when an assignment has no principal type, when other users hold the role through a group with a permanent assignment, or when such a group could not be read. A failed read of a group never hides a proven gap.
- **Skipped:**
  - Entra ID P2 and Governance are both missing, so PIM cannot make an assignment eligible.
  - When permanent assignments exist but no emergency accounts are configured.
  - When no user is proven permanent but an assignment has no principal type.
  - When users hold the role through a group with a permanent assignment: PIM for Groups can make that membership temporary, and this check cannot read that, so those users are listed in a table with their group and are never Failed. Service principals in such a group are not counted.
  - When no Global Administrator assignment is read, active or eligible (reason: No Global Administrator assignments read), because a tenant always has one (Learn: a Global Administrator cannot remove their own assignment).
  - When data cannot be read, including the members of such a group.

**Needs:** Graph `subscribedSkus`, directory role definitions, active and eligible role schedule instances (`roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances`), `groups/{id}/transitiveMembers` for a group with a permanent assignment, `users/{id}` for configured accounts (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Not proven:** Whether a group membership is permanent: PIM for Groups can make it temporary and this check does not read that. Emergency-access readiness is assessed separately.

Checks that only the emergency accounts have a permanent Global Administrator assignment. Microsoft Learn (PIM deployment plan): "Keep zero permanently active assignments for roles other than your emergency access accounts." Microsoft's Zero Trust Assessment (test 21815) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.3.1) ask for the same. The check takes the permanent Global Administrator assignments and leaves out the confirmed emergency accounts. Identity-09 counts every person with Global Administrator, permanent and eligible, against Microsoft's fewer than five. Without confirmed emergency accounts the outcome stays Skipped, because an unconfirmed set is different from an empty set. If there are no permanent assignments, the subtraction is moot and there is nothing to confirm.

**How to read the result**
- **Passed:** No user has a permanent Global Administrator assignment, or only the configured emergency accounts have one.
- **Failed:** At least one user who is not an emergency account has a permanent Global Administrator assignment (assignment type Assigned, no end date). The table lists each of them. The summary adds a sentence when an assignment has no principal type, when other users hold the role through a group with a permanent assignment, or when such a group could not be read. A failed read of a group never hides a proven gap.
- **Skipped:** Entra ID P2 and Governance are both missing, so PIM cannot make an assignment eligible. Also when permanent assignments exist but no emergency accounts are configured. Also when no user is proven permanent but an assignment has no principal type. Also when users hold the role through a group with a permanent assignment: PIM for Groups can make that membership temporary, and this check cannot read that, so those users are listed in a table with their group and are never Failed. Also when no Global Administrator assignment is read, active or eligible (reason: No Global Administrator assignments read), because a tenant always has one (Learn: a Global Administrator cannot remove their own assignment). Also when data cannot be read, including the members of such a group.

**Needs:** Graph `subscribedSkus`, directory role definitions, active and eligible role schedule instances (`roleAssignmentScheduleInstances` and `roleEligibilityScheduleInstances`), `groups/{id}/transitiveMembers` for a group with a permanent assignment, `users/{id}` for configured accounts (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Not proven:** Whether a group membership is permanent: PIM for Groups can make it temporary and this check does not read that. Emergency-access readiness is assessed separately.

## How to fix

For each administrator in the table:

1. Check that the person can do MFA and can activate a role in PIM.
2. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments**, and give an eligible assignment. If a smaller role is enough, give that one instead of Global Administrator.
3. Let the person activate it once, then remove the permanent assignment.

Keep your emergency accounts permanent: they must work when PIM does not.

**A group holds the role:** use PIM for Groups to make the membership eligible, or give the people their own eligible assignment. This check cannot read whether a membership is temporary, so the result stays Skipped while users hold the role this way.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Plan a PIM deployment](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-deployment-plan).

<!--- Results --->
%TestResult%

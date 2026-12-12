Checks whether an enabled CA policy matches the Microsoft template "Require MFA for all users": it includes All users, targets All resources, sets no other condition, and requires MFA (or an authentication strength) without an OR alternative that bypasses it. A policy narrowed by device platforms, locations, client apps other than all, user, sign-in or insider risk, a device filter or authentication flows applies to only part of the sign-ins and does not count as the baseline. Foundation-07 separately inventories user exclusions.

**How to read the result**
- **Passed:** At least one enabled policy includes All users, targets All resources without excluded applications, sets no narrowing condition, and requires MFA or an authentication strength with no OR alternative that bypasses it.
- **Investigate:** Only policies that would pass also exclude one or more applications; the table lists each excluded application by name per policy. Also when the CA policies cannot be read.
- **Failed:** No enabled policy includes All users, targets All resources without a narrowing condition and requires MFA. The table lists the all-users MFA policies that were found and why each one is not the baseline.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph) and `servicePrincipals` (names of excluded applications). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** User, group and role exclusions are not evaluated here (Foundation-07 inventories them), nor whether an excluded application is covered by another MFA policy. The setting alone does not establish effective coverage.

<!--- Results --->
%TestResult%

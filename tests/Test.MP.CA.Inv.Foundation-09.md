Checks whether an enabled CA policy includes All users and requires MFA (or an authentication strength), without an OR alternative that bypasses it. This supports an MFA baseline but does not establish that it covers all users and resources. Foundation-07 separately inventories exclusions.

**How to read the result**
- **Passed:** At least one enabled policy includes All users and requires MFA or an authentication strength, with no OR alternative that bypasses it.
- **Investigate:** The CA policies cannot be read.
- **Failed:** No policy meets the Passed condition.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Exclusions, application scope and other policy conditions are not evaluated; the setting alone does not establish effective coverage.

<!--- Results --->
%TestResult%

Checks whether there is an enabled CA policy that enforces MFA (or an authentication strength) for all users. This is the most fundamental CA/Secure Score recommendation and a different question from Foundation-07: that one flags the absence of exclusions, this one flags the absence of the baseline itself.

**How to read the result**
- **Passed:** At least one enabled policy includes All users and requires MFA or an authentication strength, with no OR alternative that bypasses it.
- **Investigate:** The CA policies cannot be read.
- **Failed:** No policy meets the Passed condition.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CaiGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Exclusions are not evaluated; only the MFA or authentication-strength requirement is checked.

<!--- Results --->
%TestResult%

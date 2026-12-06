A tenant can hold at most 240 Conditional Access policies. Report-only and disabled policies count toward that just as much as enabled ones, and that's the trap: a migration project stacks temporary report-only policies on top of the existing set and hits a ceiling nobody accounted for. At the limit, no more policies fit. The 80 percent warning threshold is this module's own judgment call; the limit itself is Microsoft's statement.

**Review question:** Is there room for the policies you still need to create?

**How to read the result**
- **Passed:** Fewer than 192 CA policies; all states count.
- **Investigate:** 192 to 239 policies, or the policies cannot be read.
- **Failed:** 240 or more policies.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The 192-policy threshold is CAInventory's 80% judgment, not a Microsoft requirement.

<!--- Results --->
%TestResult%

A tenant can hold at most 240 Conditional Access policies. Report-only and disabled policies count toward that just as much as enabled ones, and that's the trap: a migration project stacks temporary report-only policies on top of the existing set and hits a ceiling nobody accounted for. At the limit, no more policies fit. Microsoft Learn states: "Conditional Access has a limit of 240 policies per tenant." The warning from 192 policies is 80 percent of that limit; this margin is CAInventory's own judgment, not a Microsoft number.

**Review question:** Is there room for the policies you still need to create?

**How to read the result**
- **Passed:** Fewer than 192 CA policies (80 percent of the limit of 240); all states count.
- **Investigate:** 192 to 239 policies, so less than 20 percent of the room is left.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** 240 or more policies: the documented limit is reached.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The 192-policy warning is CAInventory's own 80 percent margin, not a Microsoft requirement; only the 240 limit is Microsoft's. The check does not judge whether the policies could be merged.

<!--- Results --->
%TestResult%

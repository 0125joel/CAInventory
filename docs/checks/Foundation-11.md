# Foundation-11: Number of CA policies against the tenant limit

A tenant can hold at most 240 Conditional Access policies. Report-only and disabled policies count toward that just as much as enabled ones, and that's the trap: a migration project stacks temporary report-only policies on top of the existing set and hits a ceiling nobody accounted for. At the limit, no more policies fit. Microsoft Learn states: "Conditional Access has a limit of 240 policies per tenant." The warning from 192 policies is 80 percent of that limit; this margin is CAInventory's own judgment, not a Microsoft number.

**How to read the result**
- **Passed:** Fewer than 240 CA policies; all states count. Rules of policy plans have limits of their own, are not counted and are named. From 192 policies (80 percent of the limit of 240) the result adds that room is running out, so less than 20 percent of the room is left.
- **Investigate:** The policies cannot be read.
- **Failed:** 240 or more policies: the documented limit is reached.

**Needs:** Graph `identity/conditionalAccess/policies` and `identity/conditionalAccess/plans` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The 192-policy warning is CAInventory's own 80 percent margin, not a Microsoft requirement; only the 240 limit is Microsoft's. The check does not judge whether the policies could be merged.

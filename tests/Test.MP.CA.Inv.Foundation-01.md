Checks whether the tenant holds the licenses your planned controls need: Entra ID P1 for Conditional Access, P2 for risk and PIM, Intune for device compliance. No license means a control cannot be enforced compliantly, no matter how well you design it.

**Review question:** Does this license cover the controls you want to enforce?

**How to read the result**
- **Passed:** Entra ID P1, P2 and Intune Plan 1 capabilities are all present.
- **Investigate:** P1 is present but P2 or Intune Plan 1 is missing.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** No Entra ID P1 capability is detected.

**Needs:** Graph `subscribedSkus` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Per-user license assignment or planned-control coverage. A present capability means the tenant holds the license, not that every user has it assigned.

<!--- Results --->
%TestResult%

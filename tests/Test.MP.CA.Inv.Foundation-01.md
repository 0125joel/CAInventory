Checks whether the tenant holds the licenses your planned controls need: Entra ID P1 for Conditional Access, P2 for risk and PIM, Intune for device compliance. No license means a control cannot be enforced compliantly, no matter how well you design it.

**How to read the result**
- **Passed:** P1 is present, and P2 and Intune Plan 1 are too, or no policy that is on or in report-only needs the missing one. The result names what is missing.
- **Skipped:** License data cannot be read.
- **Failed:** No Entra ID P1 capability is detected. Also Failed when a policy that is on or in report-only uses user, sign-in or insider risk without P2, or requires a compliant device or app protection without Intune Plan 1.

**Needs:** Graph `subscribedSkus` and, when P2 or Intune is missing, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Per-user license assignment or planned-control coverage. A present capability means the tenant holds the license, not that every user has it assigned. Other licenses, such as Workload ID Premium, are not checked against the policies.

<!--- Results --->
%TestResult%

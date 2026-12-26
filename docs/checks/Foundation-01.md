# Foundation-01: License coverage for CA controls

Checks whether the tenant holds the licenses your planned controls need: Entra ID P1 for Conditional Access, P2 for risk and PIM, Intune for device compliance. Without the license, you may not use the control, however well the policy is designed.

**How to read the result**
- **Passed:** P1 is present, and P2 and Intune Plan 1 are too, or no policy that is on or in report-only needs the missing one. The result says what cannot be used without the missing license.
- **Skipped:** License data cannot be read.
- **Investigate:** a policy that needs a missing license has a state that this pack does not know.
- **Failed:** No Entra ID P1 capability is detected. Also Failed when a policy that is on or in report-only uses user, sign-in, insider or agent risk without P2, or requires a compliant device or app protection without Intune Plan 1. A policy that also accepts another control, such as MFA or a hybrid joined device, does not need Intune.

A license counts while its subscription is active or in the grace period after its end (`capabilityStatus` Enabled or Warning), not when it is suspended, deleted or locked out.

**Needs:** Graph `subscribedSkus` and, when P2 or Intune is missing, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Per-user license assignment or planned-control coverage. A present capability means the tenant holds the license, not that every user has it assigned. Other licenses, such as Workload ID Premium, are not checked against the policies. Agent risk needs a license for Microsoft Agent 365 next to Entra ID P2 (Microsoft Learn); only Entra ID P2 is read.

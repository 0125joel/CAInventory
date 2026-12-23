Checks whether the tenant holds the licenses your planned controls need: Entra ID P1 for Conditional Access, P2 for risk and PIM, Intune for device compliance. Without the license, you may not use the control, however well the policy is designed.

**How to read the result**
- **Passed:** P1 is present, and P2 and Intune Plan 1 are too, or no policy that is on or in report-only needs the missing one. The result names what is missing.
- **Skipped:** License data cannot be read.
- **Failed:** No Entra ID P1 capability is detected. Also Failed when a policy that is on or in report-only uses user, sign-in or insider risk without P2, or requires a compliant device or app protection without Intune Plan 1.

A license counts while its subscription is active or in the grace period after its end (`capabilityStatus` Enabled or Warning), not when it is suspended, deleted or locked out.

**Needs:** Graph `subscribedSkus` and, when P2 or Intune is missing, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Per-user license assignment or planned-control coverage. A present capability means the tenant holds the license, not that every user has it assigned. Other licenses, such as Workload ID Premium, are not checked against the policies.

## How to fix

**No Entra ID P1:** buy Microsoft Entra ID P1, or a plan that includes it. Without it, Conditional Access cannot be used.

**A policy needs a license you do not have:** the table names the policy and the license. Choose one:

- Add the missing license: Entra ID P2 for risk, Intune Plan 1 for a compliant device or app protection.
- Or take the condition or control that needs it out of the policy. Look first at what the policy protects without it.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

See [Conditional Access license requirements](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview#license-requirements).

<!--- Results --->
%TestResult%

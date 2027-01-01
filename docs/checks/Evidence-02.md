# Evidence-02: No sign-ins without Conditional Access

Looks for applications with interactive sign-ins where no Conditional Access policy applied, judged per policy result. Only interactive sign-ins within the log window are measured.

- No policy evaluated at all is a real coverage gap.
- Policies evaluated but whose conditions did not hold can be a deliberate exclusion.
- Policies that are off or report-only are designed but not enforced.

**Review question:** Is this traffic without Conditional Access explainable?

**How to read the result**
- **Passed:** every assessed sign-in has at least one policy result success or failure, so an enabled policy applied to it. Only the sign-ins that were read are covered. Failed sign-ins without an applied policy are not counted: they gave no access, and a sign-in that fails before the user is known never reaches Conditional Access. Sign-ins to Windows itself (the app Windows Sign In) are not counted either: [Conditional Access does not apply to them](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reports-faq). Configured emergency accounts are shown in the table, not counted. Some sign-ins of Microsoft itself are exempt and stay in the table. Also Passed when no sign-in is left to assess.
- **Investigate:** a policy result is unknown or not final (`unknown`, `notEnoughInformation` or a value this check does not know; the finding names the value) and no sign-in is proven to be without a policy. Also when no interactive sign-in is returned, when a policy result was not returned for a sign-in, or when policies are on but no sign-in shows an evaluated policy (permissions), and when a Graph read fails.
- **Failed:** a sign-in (not failed, not an emergency account, not the Windows sign-in) has only notApplied, notEnabled, notAppliedAllAppsExclusion or report-only results, or no evaluated policy. The table lists each application with its sign-in count, when it was last seen, users, policy results and the reason (Why). A result value this check does not know never hides such a sign-in; the finding names the value and how many sign-ins have it.

Days that no source proves to hold are named under **Not assessed**; they do not change the result. See [Sign-ins older than 30 days](../configuration.md#sign-ins-older-than-30-days). Older sign-ins from a log that does not hold their policies, for example after a transformation of `SigninLogs` that leaves `ConditionalAccessPolicies` out, are named under **Policies not stored** and not judged. An older sign-in counts like a recent one, so a gap that you closed stays Failed until its last sign-in is older than `CAInventory.LookbackDays`.

**Needs:** Graph (`auditLogs/signIns` for the last 30 days, `identity/conditionalAccess/policies`, `servicePrincipals` for application names, `users` for the configured emergency accounts). For older sign-ins, up to `CAInventory.LookbackDays` (default 90), a workspace or Microsoft Defender, both optional; optionally `CAInventory.TenantId`; the emergency accounts `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.

**Not proven:** results cover observed interactive traffic only. A sign-in before the first factor never reaches Conditional Access. Microsoft exempts some sign-ins from Conditional Access to avoid a circular dependency, for example for device registration; the log does not mark those, so they can show up as a gap.

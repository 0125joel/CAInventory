# Condition-10: CA policy blocks legacy authentication

Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** enabled all-users policies with a block grant, for all resources and with no condition besides client apps, cover both `exchangeActiveSync` and `other` (in one policy or spread over several), and no successful known legacy-client sign-in, in the interactive or the non-interactive log, was observed after the earliest change of the policies that block its client type. Earlier sign-ins are listed.
- **Passed with a target set:** With a target set (`CAInventory.TargetPolicyInclude` or `CAInventory.TargetPolicyExclude`) a policy in report-only counts as if it were on. The result is then Passed on the design, also when legacy clients still sign in, and says that the block is not fully on yet.
- **Failed:** no such policy exists, the only blocks are narrowed by another condition such as an authentication flow or a location (the column Counted names why), or the policies block only one of the two legacy client types. Also Failed when a user is not covered for one of the two types: no block that is on reaches the user, for example because an excluded group leaves the user out of the only block. The table names the user.
  Also Failed when a legacy client signed in successfully, in the interactive or the non-interactive log, after the earliest change of the policies that block its client type, for example through an exclusion. The result counts only those sign-ins. The tables show them per client app and per user.
- **Skipped:** Data cannot be read. Also when a policy blocks legacy authentication but no sign-ins were returned in either log, when the blocking policy has no date, or when the policy changed less than 7 days ago and all legacy sign-ins are from before it (the 7 days are CAInventory's own margin). Run the check again after 7 days. Also when the non-interactive sign-in log cannot be read, so legacy use after the block is not established (reason 'Non-interactive sign-ins not read'), or when that log returned no sign-ins at all (reason 'No non-interactive sign-ins returned').

**What counts**
- A policy counts only when it applies to all resources, with no excluded application, by name or with an application filter (Microsoft's template: All resources).
- For `exchangeActiveSync` a policy that includes Exchange Online also counts when no application filter leaves apps out, because Microsoft Learn says Exchange Online should be the only app in an Exchange ActiveSync policy. A policy that falls out because of this is shown with 'part of the resources' in the column Counted.
- Microsoft's template blocks both client types.
- Policies count together per user and per client type, as Condition-07 does: two policies that together block a user for a type cover that user. Emergency accounts and Directory Synchronization Accounts are left out, as in the other coverage checks.

From the non-interactive log only the sign-ins with a legacy client are read, from Graph, so the read stays short in a large tenant. A workspace is not needed.

Days that no source proves to hold are named under **Not assessed**; they do not change the result. See [Sign-ins older than 30 days](../configuration.md#sign-ins-older-than-30-days).

**Needs:** Graph `identity/conditionalAccess/policies` and `auditLogs/signIns` for the interactive sign-ins of the last 30 days; for older ones, up to `CAInventory.LookbackDays` (default 90, 1 to 90), a workspace or Microsoft Defender, both optional; the non-interactive sign-ins with a legacy client of the last `CAInventory.ImpactLookbackDays` days (default 14, 1 to 30), from the same endpoint; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** Protocols turned off in Exchange Online instead of blocked by Conditional Access are not seen. Learn warns that the sign-in log can be inaccurate for Exchange ActiveSync; the check still counts those sign-ins. Excluded users and groups are judged per user, as described under What counts: a user that no block reaches is Failed. The date of a policy is its last change (`modifiedDateTime`, else `createdDateTime`), not the moment it started to block, so sign-ins before that change may have got past an earlier version of the policy.

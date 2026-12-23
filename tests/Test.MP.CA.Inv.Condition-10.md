Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** enabled all-users policies with a block grant, for all resources and with no condition besides client apps, cover both `exchangeActiveSync` and `other` (in one policy or spread over several), and no successful known legacy-client sign-in, in the interactive or the non-interactive log, was observed after the earliest change of the policies that block its client type. Earlier ones are listed. With a target set (`CAInventory.TargetPolicyInclude` or `CAInventory.TargetPolicyExclude`) a policy in report-only counts as if it were on. The result is then Passed on the design, also when legacy clients still sign in, and says that the block is not fully on yet.
- **Failed:** no such policy exists, the only blocks are narrowed by another condition such as an authentication flow or a location (the table names them), or the policies block only one of the two legacy client types. A policy counts only when it applies to all resources, with no excluded application (Microsoft's template: All resources). For `exchangeActiveSync` a policy that includes Exchange Online also counts, because Microsoft Learn says Exchange Online should be the only app in an Exchange ActiveSync policy. A policy that falls out because of this is listed as narrowed, with 'part of the resources'. Microsoft's template blocks both. Also Failed when a legacy client signed in successfully, in the interactive or the non-interactive log, after the earliest change of the policies that block its client type, for example through an exclusion. The result counts only those sign-ins, and the table shows them per client app.
- **Skipped:** Data cannot be read. Also when a policy blocks legacy authentication but no sign-ins were returned in either log, when the blocking policy has no date, or when the policy changed less than 7 days ago and all legacy sign-ins are from before it (the 7 days are CAInventory's own margin). Run the check again after 7 days. Also when the non-interactive sign-in log cannot be read, so legacy use after the block is not established (reason 'Non-interactive sign-ins not read'), or when that log returned no sign-ins at all (reason 'No non-interactive sign-ins returned').

From the non-interactive log only the sign-ins with a legacy client are read, from Graph, so the read stays short in a large tenant. A workspace is not needed.

**Needs:** Graph `identity/conditionalAccess/policies` and `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90); the non-interactive sign-ins with a legacy client of the last `CAInventory.ImpactLookbackDays` days (default 14, 1 to 30), from the same endpoint; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** Protocols turned off in Exchange Online instead of blocked by Conditional Access are not seen. Learn warns that the sign-in log can be inaccurate for Exchange ActiveSync; the check still counts those sign-ins. Excluded users and groups are not judged: a block that excludes them still counts. The date of a policy is its last change (`modifiedDateTime`, else `createdDateTime`), not the moment it started to block, so sign-ins before that change may have got past an earlier version of the policy.

## How to fix

**No policy counts:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy:

1. **Users:** include **All users**, exclude your emergency accounts.
2. **Target resources:** **All resources**, without exclusions.
3. **Conditions** > **Client apps**: only **Exchange ActiveSync clients** and **Other clients**. Set no other condition.
4. **Grant:** **Block access**.
5. Start with **Report-only**, look at `MP.CA.Inv.Condition-11` for who would be blocked, then set the policy to **On**.

**A policy exists but does not count:** In Report-only or off, set it to **On** after testing. If the table has a column Narrowed by, remove the condition it names, because the policy now applies to only part of the sign-ins. An excluded application also makes it count for only part of the resources; remove that exclusion.

**Only one of the two client types is blocked:** select both.

**Sign-ins still succeed after the block:** the table shows them per client app. Check which user it is and whether an exclusion in the policy lets that user through. Microsoft warns that the log can be inaccurate for Exchange ActiveSync.

**The policy changed less than 7 days ago:** run the test again after 7 days.

See [Block legacy authentication](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication).

<!--- Results --->
%TestResult%

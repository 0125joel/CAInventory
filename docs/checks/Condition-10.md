# Condition-10: CA policy blocks legacy authentication

Checks whether there is an enabled CA policy that blocks legacy authentication (exchangeActiveSync/other clientAppTypes). Condition-09 only measures observed usage; this measures whether enforcement is actually in place, regardless of current usage.

**How to read the result**
- **Passed:** enabled block policies, for all resources and with no condition besides client apps, cover both `exchangeActiveSync` and `other` for every user (in one policy or spread over several; a block for one group covers that group's users, as in Condition-07). The finding names the policies and the users that they leave out. The sign-in logs are not read here: whether legacy clients still get in is judged by `MP.CA.Inv.Condition-09`.
- **Passed with a target set:** With a target set (`CAInventory.TargetPolicyInclude` or `CAInventory.TargetPolicyExclude`) a policy in report-only counts as if it were on. The result is then Passed on the design, also when legacy clients still sign in, and says that the block is not fully on yet.
- **Failed:** no such policy exists, the only blocks are narrowed by another condition such as an authentication flow or a location (the column Counted names why), or the policies block only one of the two legacy client types. Also Failed when a user is not covered for one of the two types: no block that is on reaches the user, for example because an excluded group leaves the user out of the only block. The table names the user.
- **Investigate:** Data cannot be read.

**What counts**
- A policy counts only when it applies to all resources, with no excluded application, by name or with an application filter (Microsoft's template: All resources).
- For `exchangeActiveSync` a policy that includes Exchange Online also counts when no application filter leaves apps out, because Microsoft Learn says Exchange Online should be the only app in an Exchange ActiveSync policy. A policy that falls out because of this is shown with 'part of the resources' in the column Counted.
- Microsoft's template blocks both client types.
- Policies count together per user and per client type, as Condition-07 does: two policies that together block a user for a type cover that user. Emergency accounts and Directory Synchronization Accounts are left out, as in the other coverage checks.
- A user whom a policy blocks at every sign-in, on all resources and without any condition, is covered too: a block wins from every other policy (Microsoft Learn). The table shows that policy, and the steps never add people to it.

**Needs:** Graph `identity/conditionalAccess/policies`; the users, groups and roles that the policies name. Permissions: `Policy.Read.All`, `User.Read.All`, `Group.Read.All` and `RoleManagement.Read.Directory`. `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** Protocols turned off in Exchange Online instead of blocked by Conditional Access are not seen. Excluded users and groups are judged per user, as described under What counts: a user that no block reaches is Failed.

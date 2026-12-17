Checks whether Entra sign-in and audit logs flow to a Log Analytics workspace via diagnostic settings. Without that pipeline you're stuck with Graph retention, and that is license-dependent: seven days on Entra ID Free, thirty days on P1 and P2. With a workspace you can look back over a much longer window.

**Review question:** Are the logs being written to where you need them?

**How to read the result**
- **Passed:** the Entra diagnostic settings name exactly one Log Analytics workspace whose retention can be read. The finding shows the workspace, its sign-in log retention against your lookback, and whether SignInLogs is sent.
- **Investigate:** the settings name no workspace, or more than one workspace is found.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset) (Maester reason NotConnectedAzure). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** no Entra diagnostic settings are returned.

**Needs:** Azure ARM via Read-CAInvArm (Entra diagnostic settings, the workspace and its SigninLogs table). The Azure context must match `CAInventory.TenantId` (or the Graph tenant when unset). The SigninLogs table retention is used when set, otherwise the workspace default. No Log Analytics query.

**Not proven:** complete log collection, or that all retained data is queryable. Passed does not require the SignInLogs category to be enabled in the diagnostic setting (Evidence-06 checks that).

<!--- Results --->
%TestResult%

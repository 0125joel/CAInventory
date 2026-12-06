Determines whether the log-dependent controls carry meaning: is the effective window equal to the desired one, and are there diagnostic settings. A window shorter than requested doesn't make log conclusions useless, but it does make them less far-reaching.

**Review question:** Will this let you demonstrate what happened later?

**How to read the result**
- **Passed:** not returned by this test.
- **Investigate:** always. The retention is shorter than requested; the selected workspace does not list the SignInLogs category; or retention covers the window but cannot prove complete collection. It also applies when the window cannot be determined.

**Needs:** Azure ARM via Read-CaiArm (Entra diagnostic settings, workspace, SigninLogs table), with an Azure context matching `CAInventory.TenantId`. Maester settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId` (or the `CAI.LogAnalytics` connection) to select a workspace. SigninLogs table retention is used when set, otherwise the workspace default. Without diagnostic workspace: Graph `subscribedSkus`.

**Not proven:** retention and diagnostic settings alone cannot prove complete collection or queryable history.

<!--- Results --->
%TestResult%

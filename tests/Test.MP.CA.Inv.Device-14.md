Checks that every enabled internal user can only get in from a compliant or Microsoft Entra hybrid joined device, for all resources (Microsoft's template "Require device compliance", Zero Trust 21892, CIS 5.2.2.9). Local guests are internal users and are included. External users are left out, because Microsoft Learn advises against a device requirement for them without trust in their home tenant (see `MP.CA.Inv.Identity-20`).

This stops the technique Valid Accounts: Cloud Accounts (T1078.004): a stolen password, token or MFA approval does not open company data from the attacker's own device (mitigation M1036, account use policies).

**How to read the result**
- **Passed:** Every enabled internal user is covered by enabled policies for all modern sign-ins and all resources that require a compliant or hybrid joined device, or block. A policy that offers MFA or app protection as an alternative (OR) does not count, because the device is then not required. A policy that sets a location, risk, client app or authentication flow condition does not count. Policies limited to device platforms count together when no platform is left out, including a platform Microsoft Entra does not recognize. When a counted policy excludes single applications, the summary says so; `MP.CA.Inv.Foundation-12` judges those. Configured emergency accounts and Directory Synchronization Accounts may be left out.
- **Failed:** At least one internal user is not covered, or no policy counts. App protection alone is Failed. Microsoft Learn offers alternatives for organizations that are not ready to require managed devices; app protection on mobile devices is judged by `MP.CA.Inv.Device-11`. The summary says how many policies were not counted and why.
- **Investigate:** The users are covered only when a device filter is counted that does not apply to every unmanaged device, or whose effect cannot be told from the rule. The table shows the filter.
- **Skipped:** The policies, users, group members or role holders could not be read and nothing proves a gap; or there is no enabled internal user; or no emergency accounts are configured and only permanent Global Administrators are uncovered.

**Needs:** Microsoft Entra ID P1, and Intune or hybrid join to have managed devices. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`); `users` (permission `User.Read.All`), `groups/{id}/transitiveMembers` (permission `Group.Read.All`) and, for policies on roles, `roleManagement/directory/roleAssignmentScheduleInstances` (permission `RoleManagement.Read.Directory`). Optional fact: successful interactive sign-ins of members from a device that is not managed, from `SigninLogs` in Log Analytics. It never changes the result and is left out when the logs cannot be read.

**Not proven:** Whether a managed device is really secure (see `MP.CA.Inv.Device-02` to `Device-05`); access by external users; sign-ins of legacy clients (see `MP.CA.Inv.Condition-10`); access by workload identities and agents.

<!--- Results --->
%TestResult%

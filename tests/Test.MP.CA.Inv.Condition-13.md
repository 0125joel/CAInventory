Checks whether authentication transfer is blocked on all resources for every enabled user. Microsoft Learn advises to block it unless there is a documented business need (also Zero Trust Assessment test 21828 and CIS 5.2.2.17).

With authentication transfer (in preview, on by default) a user scans a QR code in a Microsoft app on a PC and is then signed in on a mobile device, without entering a password or doing MFA again. Whoever can use the signed-in session on the PC can therefore move it to a device of their own (MITRE ATT&CK T1550.001). When the flow is blocked, the other device has to sign in by itself.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by a policy that is on, has authentication transfer in its authentication flows condition, targets all resources and blocks access. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed. Also Passed when the users who are not covered are accepted as a business need (see below).
- **Failed:** At least one enabled user is not covered, or no policy counts. The summary says whether no policy targets authentication transfer, the policies are off or in report-only, or they block only part of the resources or sign-ins.
- **Skipped:** The policies could not be read, or a read that decides whether a user is covered failed, and no other user is proven to be uncovered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, or when no emergency accounts are configured and every uncovered user is a permanent Global Administrator.

**What counts**
- A user is covered when at least one policy that counts includes the user (all users, the user, a group the user is a direct or nested member of, a role the user actively holds, or the guest type) and that same policy does not exclude the user. Which users one policy targets does not matter, as long as everyone ends up covered.
- A policy that also sets a device platform, location, client app, risk or device filter condition blocks only part of the sign-ins and does not count. The table says what narrows it.
- A policy that excludes `Office365` does not count, because that leaves out Exchange Online, SharePoint Online and Teams. When a counted policy excludes single applications, the summary says so; `MP.CA.Inv.Foundation-12` judges those exclusions.
- A group that no longer exists includes and excludes nobody.

**Accepting a business need:** Only your organization can decide that it needs authentication transfer. Document that, then add an entry to `CAInventory.AcceptedFindings`: `MP.CA.Inv.Condition-13|All users=yyyy-MM-dd` when everyone may use it, or a user (id or user principal name) or a group (id or display name) in place of `All users`. A group counts only when a blocking policy excludes it, and then for the members it leaves out. An entry is valid for 365 days. Accepted users stay in the table as Accepted.

**Use in the sign-in logs:** When Log Analytics can be read, the summary also says how often authentication transfer was used in the last `CAInventory.ImpactLookbackDays` days (default 14). This never changes the result.

**Needs:** Graph `identity/conditionalAccess/policies` (permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and the role assignments (`RoleManagement.Read.Directory`) for the groups and roles that the policies use. Optional: a Log Analytics workspace with the `SigninLogs` table. Settings `CAInventory.AcceptedFindings`, `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`, `CAInventory.WorkspaceId` and `CAInventory.ImpactLookbackDays`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** The result shows the users, group members and role assignments at the time of the run. Eligible roles count only once they are activated. Disabled accounts, user accounts of agents and workload identities are not counted. Which of your apps support authentication transfer is not checked.

## How to fix

**No policy blocks it:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy:

1. **Users:** include **All users**, exclude your emergency accounts.
2. **Target resources:** **All resources**.
3. **Conditions** > **Authentication flows**: set **Configure** to **Yes** and select **Authentication transfer**.
4. **Grant:** **Block access**.
5. Start with **Report-only**, look at the policy impact, then set the policy to **On**. A policy in Report-only does not count.

A policy that already blocks device code flow for all users and all resources can do this too: also select **Authentication transfer** in its condition.

**A policy exists but does not count:** set it to **On**, or remove the condition that the table names under Narrowed by.

**Some users are not covered:** the table says per user which exclusion or missing assignment causes it. Remove that exclusion or include the user. If the exception is needed, document it and accept it as described above. A custom role, or a role on an administrative unit, does not bring anyone under a policy: include those users or a group instead.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Block authentication flows with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows#authentication-transfer-policies).

<!--- Results --->
%TestResult%

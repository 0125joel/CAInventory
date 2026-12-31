# Condition-13: Authentication transfer blocked

Checks whether authentication transfer is blocked on all resources for every enabled user. Microsoft Learn advises to block it unless there is a documented business need (also Zero Trust Assessment test 21828 and CIS 5.2.2.17).

With authentication transfer (in preview, on by default) a user scans a QR code in a Microsoft app on a PC and is then signed in on a mobile device, without entering a password or doing MFA again. Whoever can use the signed-in session on the PC can therefore move it to a device of their own (MITRE ATT&CK T1550.001). When the flow is blocked, the other device has to sign in by itself.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by a policy that is on, has authentication transfer in its authentication flows condition, targets all resources and blocks access. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed. Also Passed when the users who are not covered are accepted as a business need (see below).
- **Failed:** At least one enabled user is not covered, or no policy counts. The finding says whether no policy targets authentication transfer, the policies are off or in report-only, or they block only part of the resources or sign-ins.
- **Investigate:** A read that decides whether a user is covered failed, and no other user is proven to be uncovered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, or when no emergency accounts are configured and every uncovered user is a permanent Global Administrator. Also when the policies could not be read.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition.

**What counts**
- A user is covered when at least one policy that counts includes the user (all users, the user, a group the user is a direct or nested member of, a role the user actively holds, or the guest type) and that same policy does not exclude the user. Which users one policy targets does not matter, as long as everyone ends up covered.
- A user whom a policy blocks at every sign-in, on all resources and without any condition, is covered too: a block wins from every other policy (Microsoft Learn). The table shows that policy, and the steps never add people to it.
- A policy that also sets a device platform, location, risk or device filter condition blocks only part of the sign-ins and does not count. The table says what narrows it.
- A policy for browsers and one for mobile apps and desktop clients count together: each user needs one of each. With only one of the two, the result names the client apps that it is for. A policy for legacy clients only never counts.
- A policy that excludes `Office365` does not count, because that leaves out Exchange Online, SharePoint Online and Teams. When a counted policy excludes single applications, the finding says so. `MP.CA.Inv.Foundation-12` judges those exclusions.
- A group that no longer exists includes and excludes nobody.

**Accepting a business need:** Only your organization can decide that it needs authentication transfer. Document that, then add an entry to `CAInventory.AcceptedFindings`: `MP.CA.Inv.Condition-13|All users=yyyy-MM-dd` when everyone may use it, or a user (id or user principal name) or a group (id or display name) in place of `All users`. A group counts only when a blocking policy excludes it, and then for the members it leaves out. An entry is valid for 365 days. Accepted users stay in the table as Accepted.

**Use in the sign-in logs:** When Log Analytics can be read, the finding also says how often authentication transfer was used in the last `CAInventory.ImpactLookbackDays` days (default 14). This never changes the result.

**Needs:** Graph `identity/conditionalAccess/policies` (permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and the role assignments (`RoleManagement.Read.Directory`) for the groups and roles that the policies use. Optional: a Log Analytics workspace with the `SigninLogs` table. Settings `CAInventory.AcceptedFindings`, `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`, `CAInventory.WorkspaceId` and `CAInventory.ImpactLookbackDays`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** The result shows the users, group members and role assignments at the time of the run. Eligible roles count only once they are activated. Disabled accounts, user accounts of agents and workload identities are not counted. Which of your apps support authentication transfer is not checked.

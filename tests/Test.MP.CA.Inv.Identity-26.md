Checks that every enabled guest has to sign in again within 24 hours. A guest is a B2B collaboration guest or a local guest (user type Guest). Without such a limit, a stolen session of a guest stays usable for as long as Microsoft Entra ID keeps renewing it. The check judges the outcome per guest, not the policy design.

A sign-in frequency limits how long a session or token can be used before the user has to prove who they are again. That limits what an attacker can do with a stolen web session cookie (MITRE ATT&CK T1539), in line with mitigation M1054, software configuration: limit the lifetime of a session.

**How to read the result**
- **Passed:** every enabled guest is included, and not excluded, by an enabled policy that applies to all resources, all modern clients and sets no narrowing condition, and that requires a sign-in frequency of 24 hours or less (1 day, or every time) or blocks. Policies limited to device platforms count together when they leave no platform out. Configured emergency accounts and holders of Directory Synchronization Accounts may be left out. When a counted policy excludes applications, the summary says so; `MP.CA.Inv.Foundation-12` judges those exclusions.
- **Failed:** a guest is not covered. Without a counted policy, the summary names the policies that reach guests with a longer frequency, or that are report-only, off, limited to part of the sign-ins or not for all resources. A block that applies to only part of the sign-ins (such as by country) says nothing about session lifetime and is not named.
- **Skipped:** no enabled guest was read, or the policies, users, groups or role holders that decide cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` (`Policy.Read.All`), `users` (`User.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that the policies include or exclude; optionally `CAInventory.TenantId`, and `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.

**Not proven:** the 24 hours come from the code of the Zero Trust test 21824; Microsoft Learn gives no number for guests. Sign-in frequency does not work for B2B direct connect (Microsoft Learn), and those users have no user object, so they are not judged. External members (B2B collaboration member users) have the user type Member and are not judged here. Whether a guest is actually prompted again also depends on what their home tenant and device keep signed in. Multifactor authentication for guests is checked by `MP.CA.Inv.Identity-21` and `MP.CA.Inv.Identity-23`; sessions on unmanaged devices (7 days) by `MP.CA.Inv.Condition-15`.

<!--- Results --->
%TestResult%

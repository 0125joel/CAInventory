# Condition-14: MFA every time for Intune enrollment

Checks whether every enabled user has to do MFA again each time they enroll a device in Intune, or is blocked from enrolling (CIS 5.2.2.11; Microsoft Learn describes the same policy). It looks at policies for the app Microsoft Intune Enrollment (`d4ebce55-015a-49b5-a083-c84d1797ae8c`) or for all resources.

An attacker with a stolen password or session can otherwise enroll a device of their own in the name of the user (MITRE ATT&CK T1098.005), and then get past policies that trust managed devices. With sign-in frequency **Every time**, an MFA from earlier in the session is not reused, so the enrollment needs a new proof from the user.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by a policy that is on and either requires MFA (or an authentication strength) together with sign-in frequency every time, or blocks access. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- **Failed:** At least one enabled user is not covered, or no policy counts. When no policy counts, the column Missing says what each related policy lacks. Otherwise the table lists the users who are not covered.
- **Investigate:** Every user is covered, but for some that depends on an application filter that leaves apps out or adds apps, and What If of Conditional Access does not say whether the app is in the policy. Such a filter matches the custom security attributes of an app when someone signs in ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-filter-for-applications)). When What If does say it, the result is Passed or Failed. Also Investigate when, for some users, only a policy counts that requires MFA with a sign-in frequency of which this check does not know the interval.
- **Investigate:** A read that decides whether a user is covered failed, and no other user is proven to be uncovered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account. Also when the licenses or the policies cannot be read.
- **Skipped:** The tenant has no Intune license.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition.

**What counts**
- MFA and sign-in frequency every time must be in the same policy.
- A user is covered when at least one policy that counts includes the user (all users, the user, a group the user is a direct or nested member of, a role the user actively holds, or the guest type) and that same policy does not exclude the user. Which users one policy targets does not matter, as long as everyone ends up covered.
- A policy that also sets a risk, location, platform or device filter condition applies to only part of the sign-ins and does not count. A policy for browsers and one for mobile apps and desktop clients count together: each user needs one of each. With only one of the two, the result names the client apps that it is for. A policy for legacy clients only never counts.
- The finding says how many counted policies also require a compliant device. That is information and does not decide.
- When only policies for all resources cover the app, the check passes and says so, because CIS asks for a policy that names the app.

**Needs:** Graph `subscribedSkus` and `identity/conditionalAccess/policies` (permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and the role assignments (`RoleManagement.Read.Directory`) for the groups and roles that the policies use. Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn` and `CAInventory.TenantId`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** The result shows the tenant at the time of the run. Whether the app Microsoft Intune Enrollment exists in the tenant is not checked. Enrollment restrictions and enrollment methods in Intune are not judged. Registering a device in Microsoft Entra is a separate step, checked by `MP.CA.Inv.Device-07`.

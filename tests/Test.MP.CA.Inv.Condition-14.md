Checks whether every enabled user has to do MFA again each time they enroll a device in Intune, or is blocked from enrolling (CIS 5.2.2.11; Microsoft Learn describes the same policy). It looks at policies for the app Microsoft Intune Enrollment (`d4ebce55-015a-49b5-a083-c84d1797ae8c`) or for all resources.

An attacker with a stolen password or session can otherwise enroll a device of their own in the name of the user (MITRE ATT&CK T1098.005), and then get past policies that trust managed devices. With sign-in frequency **Every time**, an MFA from earlier in the session is not reused, so the enrollment needs a new proof from the user.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by a policy that is on and either requires MFA (or an authentication strength) together with sign-in frequency every time, or blocks access. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- **Failed:** At least one enabled user is not covered, or no policy counts. The column Missing says what each related policy lacks.
- **Skipped:** The tenant has no Intune license. Also when the licenses, the policies or a read that decides whether a user is covered failed, and no other user is proven to be uncovered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account.

**What counts**
- MFA and sign-in frequency every time must be in the same policy.
- A user is covered when at least one policy that counts includes the user (all users, the user, a group the user is a direct or nested member of, a role the user actively holds, or the guest type) and that same policy does not exclude the user. Which users one policy targets does not matter, as long as everyone ends up covered.
- A policy that also sets a risk, location, platform, client app or device filter condition applies to only part of the sign-ins and does not count.
- The summary says how many counted policies also require a compliant device. That is information and does not decide.
- When only policies for all resources cover the app, the check passes and says so, because CIS asks for a policy that names the app.

**Needs:** Graph `subscribedSkus` and `identity/conditionalAccess/policies` (permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and the role assignments (`RoleManagement.Read.Directory`) for the groups and roles that the policies use. Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn` and `CAInventory.TenantId`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** The result shows the tenant at the time of the run. Whether the app Microsoft Intune Enrollment exists in the tenant is not checked. Enrollment restrictions and enrollment methods in Intune are not judged. Registering a device in Microsoft Entra is a separate step, checked by `MP.CA.Inv.Device-07`.

## How to fix

**No policy counts:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy:

1. **Users:** include **All users**, exclude your emergency accounts.
2. **Target resources** > **Select resources**: **Microsoft Intune Enrollment**. In a new tenant this app does not exist yet. An administrator adds it first with `New-MgServicePrincipal -AppId d4ebce55-015a-49b5-a083-c84d1797ae8c`.
3. **Grant:** **Require multifactor authentication** or an authentication strength. The steps of Microsoft also select a compliant device; this check does not need that.
4. **Session** > **Sign-in frequency**: **Every time**.
5. Start with **Report-only**, look at the policy impact, then set the policy to **On**. A policy in Report-only does not count.

**A policy exists but lacks something:** add what the column Missing names to that same policy. A second policy with only the missing part does not count.

**Some users are not covered:** the table says per user which exclusion or missing assignment causes it. Remove that exclusion or include the user. A custom role, or a role on an administrative unit, does not bring anyone under a policy: include those users or a group instead.

Tell the people who enroll devices: for corporate Android devices and for Apple devices with automated enrollment, a second device or a Temporary Access Pass is needed to complete MFA.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Require multifactor authentication for Intune device enrollments](https://learn.microsoft.com/en-us/intune/device-enrollment/configure-multifactor-authentication).

<!--- Results --->
%TestResult%

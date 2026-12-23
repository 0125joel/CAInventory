Checks two limits on sessions on unmanaged devices, for every enabled user: the user has to sign in again within 7 days (sign-in frequency), and the browser does not keep the user signed in after it closes (persistent browser session set to never). An unmanaged device is one that is not compliant and not Microsoft Entra hybrid joined.

A token or session cookie stolen from such a device (T1539) can be used elsewhere to get into the cloud (T1550.004). The sign-in frequency limits how long that works. Without a persistent session, no cookie stays behind when the browser closes.

The limit of 7 days comes from CIS 5.2.2.13. The Microsoft template "Require reauthentication and disable browser persistence" uses 1 hour. That is an example: the summary says when your policies allow longer, and it never decides.

**How to read the result**
- **Passed:** Every enabled user, member or guest, has both limits on unmanaged devices, or can only get in from a managed device. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- **Failed:** For at least one of the two limits no policy counts, or an enabled user is not covered. The summary names the missing limit and the users.
- **Investigate:** One of two things needs a person. A limit covers everyone only when a policy counts whose device filter may leave out some unmanaged devices; the table shows the rule. Or another policy that is on makes the browser session always persistent, and Microsoft Learn does not say which policy wins.
- **Skipped:** The policies could not be read, or a read that decides whether a user is covered failed, and nothing proves a gap. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account. When the two limits differ, Failed wins over Skipped, and Skipped over Investigate.

**What counts**
- The policy is on, targets all resources and does not block. The two limits may come from different policies.
- Sign-in frequency: every time, or at most 7 days (168 hours). Browser session: **Never persistent**; that policy may be limited to the browser.
- A user is covered when at least one policy that counts includes the user (all users, the user, a group the user is a direct or nested member of, a role the user actively holds, or the guest type) and that same policy does not exclude the user. Which users one policy targets does not matter, as long as everyone ends up covered.
- A device filter must leave every unmanaged device in scope. A device that is not registered in Microsoft Entra has no properties, so only a rule with a negative operator, such as `-ne`, matches it.
- A platform, location, risk or authentication flows condition makes a policy apply to only part of the sign-ins, so it does not count. Policies per device platform do count together when they leave no platform out, unknown platforms included.
- A user who can only get in from a compliant or hybrid joined device has no session on an unmanaged device, and counts as covered for both limits.

**Needs:** Graph `identity/conditionalAccess/policies` (permission `Policy.Read.All`). When a policy could count: `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and the role assignments (`RoleManagement.Read.Directory`) for the groups and roles that the policies use. Optional: the sign-in logs in Log Analytics, for one sentence about successful interactive sign-ins from devices that are not managed, over `CAInventory.ImpactLookbackDays` days; it never changes the result. Settings `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** The sign-in frequency on managed devices: CIS 5.2.2.13 asks for 7 days or less on every device, and this check proves it for unmanaged devices only. Which limit wins when several policies apply. Mobile apps. The result shows users, groups and roles at the time of the run. Related checks: a browser that stays open (`MP.CA.Inv.Condition-16`), downloads (`MP.CA.Inv.Condition-17`), stricter limits for administrators (`MP.CA.Inv.Condition-03`) and guest sessions (`MP.CA.Inv.Identity-26`).

## How to fix

**A limit is missing:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy, or add the missing limit to one you have:

1. **Users:** include **All users**, exclude your emergency accounts.
2. **Target resources:** **All resources**.
3. **Conditions** > **Filter for devices**: **Include filtered devices in policy**, with the rule of the Microsoft template: `device.trustType -ne "ServerAD" -or device.isCompliant -ne True`. This rule also limits a device that is compliant but not hybrid joined, or the other way around. To limit unmanaged devices only, use `-and` in place of `-or`.
4. **Session** > **Sign-in frequency**: **Periodic reauthentication**, 7 days or less.
5. **Session** > **Persistent browser session**: **Never persistent**.
6. Start with **Report-only**, look at the policy impact, then set the policy to **On**. A policy in Report-only does not count.

**A policy exists but does not count:** the column Counted gives the reason, such as not all resources, longer than 7 days, or a filter that does not apply to unregistered devices.

**Some users are not covered:** the table says per user which exclusion or missing assignment causes it. A custom role, or a role on an administrative unit, does not bring anyone under a policy: include those users or a group instead.

**Investigate:** replace the device filter by the rule above, so nothing is left to judge. For an always persistent browser session, make sure that policy never applies on unmanaged devices, or remove the setting.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Require reauthentication and disable browser persistence](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-persistent-browser).

<!--- Results --->
%TestResult%

# Condition-16: Idle session timeout of 3 hours or less for Microsoft 365 web apps

Checks whether inactive users are signed out of the Microsoft 365 web apps, such as Outlook on the web and SharePoint, within 3 hours. This is the setting **Idle session timeout** in the Microsoft 365 admin center. CIS 1.3.2 asks for 3 hours or less on unmanaged devices; Microsoft Learn describes the setting without a number.

The timeout limits how long an unattended browser stays signed in, so that someone else at that device cannot use the session to reach company data.

There is a second way to pass. When every user can only get in from a managed device, nobody has a session on an unmanaged device, and the timeout is not needed there.

**How to read the result**
- **Passed:** The timeout for the Microsoft 365 web apps is 3 hours or less. Also Passed when it is longer or not set, and every enabled user, member or guest, needs a managed device (compliant or Microsoft Entra hybrid joined) for all resources, or at least for Exchange, SharePoint and Teams when a policy leaves other apps out. The finding says which of the two applies. Also Passed when there is no user to judge, so the timeout reaches no user. A policy for only the browser that requires a managed device counts, because these web apps run there.
- **Failed:** The timeout is longer than 3 hours or not set, and not every user needs a managed device. A table with users is about that second way: these users can still get in from an unmanaged device.
- **Investigate:** The timeout does not pass, and whether every user needs a managed device depends on a device filter or application filter that this check cannot prove. The table says what to judge. Also when the timeout does not pass and the policies cannot be read, and no user is proven to be uncovered.
- **Investigate:** The timeout cannot be read, or its value is zero or negative (reason `Timeout not readable`). Also when the timeout does not pass and a read that decides whether a user is covered cannot be read, and no user is proven to be uncovered. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account.

**What counts for the managed device**
- A policy that is on, for all resources, that blocks access or accepts only a compliant or hybrid joined device. A policy that excludes Exchange, SharePoint or Teams does not count, because the timeout is about those web apps.
- A device filter must keep every unmanaged device in scope. An application filter must keep Exchange, SharePoint and Teams in the policy. The pack asks What If of Conditional Access; when that gives no clear answer, a person has to look.
- Policies per device platform count together when they leave no platform out, such as a managed device on Windows and iOS and a block on every other platform. Any other policy for part of the sign-ins does not count and is named.
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.

**App-enforced restrictions:** CIS also asks for a Conditional Access policy with app-enforced restrictions, which limits the timeout to unmanaged devices. Without it the timeout applies to every device, which still meets the purpose. When the timeout does not pass, the finding says how many policies use these restrictions. They do not decide.

To limit the timeout to unmanaged devices, set the timeout and also create a Conditional Access policy for **Office 365**, with **Conditions** > **Client apps** > **Browser** and **Session** > **Use app enforced restrictions**.

**Needs:** Graph `policies/activityBasedTimeoutPolicies` (permission `Policy.Read.All`). Only when the timeout does not pass: `identity/conditionalAccess/policies`, `users` (`User.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that the policies use. Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn` and `CAInventory.TenantId` (optional).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** The timeout does not sign out everyone (Microsoft Learn): not a user who chose **Stay signed in** (`MP.CA.Inv.Condition-15` checks the persistent browser session), not a user with single sign-on from a joined device, and not in a browser that blocks third-party cookies. Desktop and mobile apps are not affected by the setting. The timeout of the Azure portal is shown and not judged.

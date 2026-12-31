# Condition-17: Downloads on unmanaged devices restricted

Checks whether users on unmanaged devices are kept from downloading files from SharePoint and OneDrive in the browser (Zero Trust Assessment test 41080, Microsoft Learn).

An attacker with a valid session can collect files from cloud storage (MITRE ATT&CK T1530), and a file on a device you do not manage is out of your control. Blocking the download, or keeping unmanaged devices out, stops that.

**Three ways to restrict downloads**
1. A Conditional Access policy with **Block downloads** through Defender for Cloud Apps. Graph shows this, so the check can prove it.
2. A policy that keeps unmanaged devices away: a block, or a compliant or hybrid joined device as the only way in. Graph shows this too.
3. A custom policy in Defender for Cloud Apps, or app-enforced restrictions. The restriction itself is then set in Defender, SharePoint or Exchange, and Graph does not return it. A person has to confirm it.

Way 1 needs a license for Defender for Cloud Apps. Without it, the SharePoint admin center can give web-only access: **Policies** > **Access control** > **Unmanaged devices** > **Allow limited, web-only access** (needs Microsoft Entra ID P1). SharePoint then creates a Conditional Access policy for all users. It is way 3, so a person has to confirm it. See [SharePoint and OneDrive unmanaged device access controls](https://learn.microsoft.com/en-us/sharepoint/control-access-from-unmanaged-devices).

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by way 1 or 2 on every unmanaged device. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed. Also Passed when every user has a restriction and a person confirmed the ones that Graph does not show (see below).
- **Investigate:** Part of the users is proven covered or may be covered, but not all. Either users have no restriction at all, and the table lists them, or a policy needs a check by a person: the column Confirm says what to look at.
- **Failed:** No policy that is on restricts these downloads, or no user is covered by any of the three ways.
- **Investigate:** A read that decides whether a user is covered failed. A user who is proven to be open stays the result while others could not be read. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account. Also when the policies could not be read.

**What counts**
- The policy covers SharePoint and OneDrive; all resources and Office 365 count too. A restriction on other apps only is named and does not count. When only an application filter decides whether SharePoint and OneDrive are in the policy, the pack asks What If of Conditional Access. Without a clear answer a person has to confirm it.
- **Monitor only** restricts nothing and never counts.
- Policies per device platform count together when they leave no platform out, such as a managed device on Windows and iOS and a block on every other platform.
- A block for part of the sign-ins without a device filter, such as a country block, says nothing about unmanaged devices and does not count.
- A policy that is off or in report-only does not count and is named.

**Confirming:** After checking what the column Confirm names, add `MP.CA.Inv.Condition-17=yyyy-MM-dd` to `CAInventory.ManualConfirmations`. With it you confirm that downloads are restricted for everyone, so give users without a restriction one first: while a user has none, the confirmation does not count and the result stays Investigate. It is valid for 365 days.

**Needs:** Graph `identity/conditionalAccess/policies` (permission `Policy.Read.All`), `users` (`User.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that the policies use. Settings `CAInventory.ManualConfirmations`, `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn` and `CAInventory.TenantId` (optional). Optional: Log Analytics with the `CloudAppEvents` table, for one sentence about session controls that acted; it never changes the result.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** The settings in Defender for Cloud Apps, SharePoint and Exchange. Attachments in Exchange. Files shared with an Anyone link, which these policies do not reach. Desktop apps and sync. Which other apps hold sensitive files; that is for your organization to decide.

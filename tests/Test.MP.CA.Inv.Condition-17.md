Checks whether users on unmanaged devices are kept from downloading files from SharePoint and OneDrive in the browser (Zero Trust Assessment test 41080, Microsoft Learn).

An attacker with a valid session can collect files from cloud storage (MITRE ATT&CK T1530), and a file on a device you do not manage is out of your control. Blocking the download, or keeping unmanaged devices out, stops that.

**Three ways to restrict downloads**
1. A Conditional Access policy with **Block downloads** through Defender for Cloud Apps. Graph shows this, so the check can prove it.
2. A policy that keeps unmanaged devices away: a block, or a compliant or hybrid joined device as the only way in. Graph shows this too.
3. A custom policy in Defender for Cloud Apps, or app-enforced restrictions. The restriction itself is then set in Defender, SharePoint or Exchange, and Graph does not return it. A person has to confirm it.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by way 1 or 2 on every unmanaged device. Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed. Also Passed when a person confirmed an Investigate result (see below).
- **Investigate:** Part of the users is proven covered or may be covered, but not all. Either users have no restriction at all, and the summary names them, or a policy needs a check by a person: the column Confirm says what to look at.
- **Failed:** No policy that is on restricts these downloads, or no user is covered by any of the three ways.
- **Skipped:** The policies could not be read, or a read that decides whether a user is covered failed. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account.

**What counts**
- The policy covers SharePoint and OneDrive; all resources and Office 365 count too. A restriction on other apps only is named and does not count.
- **Monitor only** restricts nothing and never counts.
- Policies per device platform count together when they leave no platform out, such as a managed device on Windows and iOS and a block on every other platform.
- A block for part of the sign-ins without a device filter, such as a country block, says nothing about unmanaged devices and does not count.
- A policy that is off or in report-only does not count and is named.

**Confirming:** After checking what the column Confirm names, add `MP.CA.Inv.Condition-17=yyyy-MM-dd` to `CAInventory.ManualConfirmations`. With it you confirm that downloads are restricted for everyone, so give users without a restriction one first. It is valid for 365 days and changes only an Investigate result.

**Needs:** Graph `identity/conditionalAccess/policies` (permission `Policy.Read.All`), `users` (`User.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that the policies use. Settings `CAInventory.ManualConfirmations`, `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn` and `CAInventory.TenantId` (optional). Optional: Log Analytics with the `CloudAppEvents` table, for one sentence about session controls that acted; it never changes the result.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** The settings in Defender for Cloud Apps, SharePoint and Exchange. Attachments in Exchange. Files shared with an Anyone link, which these policies do not reach. Desktop apps and sync. Which other apps hold sensitive files; that is for your organization to decide.

## How to fix

Choose one way. Exclude your emergency accounts, start with **Report-only**, and set the policy to **On** after checking the impact.

**Block downloads with Defender for Cloud Apps** (needs a license for it): In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy for **All users** and **Office 365**. Under **Conditions** > **Filter for devices**, include `device.isCompliant -ne True -and device.trustType -ne "ServerAD"`. Under **Session**, select **Use Conditional Access App Control** and choose **Block downloads**.

**Web-only access with SharePoint** (needs Entra ID P1): in the SharePoint admin center, go to **Policies** > **Access control** > **Unmanaged devices** and choose **Allow limited, web-only access**. SharePoint then creates a Conditional Access policy for all users. This gives Investigate until you confirm it, because Graph does not return the SharePoint setting.

**Keep unmanaged devices out:** require a compliant or hybrid joined device. See `MP.CA.Inv.Device-14`.

**Investigate:** give the users that the summary names a restriction, check what the column Confirm names, then record the confirmation.

These policies do not stop a download through an Anyone link, so limit those links as well.

See [Create session policies](https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad) and [SharePoint and OneDrive unmanaged device access controls](https://learn.microsoft.com/en-us/sharepoint/control-access-from-unmanaged-devices).

<!--- Results --->
%TestResult%

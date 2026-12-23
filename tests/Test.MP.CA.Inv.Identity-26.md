Checks whether every enabled guest has to sign in again within 24 hours, for all resources. A guest is a user of type Guest: a B2B collaboration guest or a local guest.

Without a policy, Microsoft Entra ID asks for a new sign-in only after 90 days without use. A stolen session cookie of a guest (MITRE ATT&CK T1539) can stay usable for all that time. A sign-in frequency limits it (mitigation M1054).

The 24 hours come from the code of Zero Trust Assessment test 21824. Microsoft Learn gives no number for guests.

**How to read the result**
- **Passed:** Every enabled guest is covered by policies that ask for a new sign-in within 24 hours, or that block.
- **Failed:** At least one guest is not covered, or no policy for all resources counts. The summary names the resources or platforms that are open, or the policies that reach guests and why they do not count.
- **Skipped:** There is no enabled guest. Also when the policies, users, groups, role definitions or role holders that decide cannot be read. Also when a policy includes or excludes the guest type of a user only for specific external tenants, because the home tenant of a user cannot be read.

**What counts**
- The policy is on, applies to all modern clients, and sets a sign-in frequency of 24 hours or less (1 day, or every time), or blocks access.
- A user is covered when at least one policy that counts includes the user (all users, the user, a group the user is a direct or nested member of, a role the user actively holds, or the guest type) and that same policy does not exclude the user. Which users one policy targets does not matter, as long as everyone ends up covered.
- A policy with a location, risk, client app or device filter condition applies to only part of the sign-ins and does not count. Policies per device platform do count together when they leave no platform out.
- A resource that one policy excludes must be covered by another. When one policy excludes Office 365 and another excludes an app, that app must be covered both as part of Office 365 and as an app outside it, because Microsoft Learn does not list the app ids of the suite. A user for whom that is not proven makes the result Skipped.
- The apps that Microsoft Learn recommends to exclude may be left out: Subscription Activation (`45a330b1-b1ec-4cc1-9161-9f03992aa49f`), the two Microsoft Defender mobile services (`a0e84e36-b067-4d5c-ab4a-3db38e598ae2` and `e724aa31-0f56-4018-b8be-f8cb82ca1196`) and, for guests, Entitlement Management (`810dcf14-1858-4bf2-8134-4c369fa3235b`). You can accept another app in `CAInventory.AcceptedFindings` as `MP.CA.Inv.Identity-26|<app id>=yyyy-MM-dd`, with the app id as the policy has it. That includes Microsoft Rights Management Services (`00000012-0000-0000-c000-000000000000`), which Microsoft Learn suggests to leave out only when trust settings or guest accounts are not possible. The summary keeps naming an accepted app.
- Conditional Access does not support custom roles (Microsoft Learn), so such a role in a policy includes and excludes nobody.
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.

**Needs:** Graph `identity/conditionalAccess/policies` (`Policy.Read.All`), `users` (`User.Read.All`), and the members of the groups (`Group.Read.All`) and holders of the roles (`RoleManagement.Read.Directory`) that the policies use. Settings `CAInventory.AcceptedFindings`, `CAInventory.TenantId`, `CAInventory.EmergencyAccountId` and `CAInventory.EmergencyAccountUpn` (optional).

**Not proven:** Whether a guest really sees a prompt also depends on what their home tenant and device keep signed in. B2B direct connect users have no user object, and a sign-in frequency does not work for them (Microsoft Learn). External members (B2B users of type Member) are not judged here. MFA for guests is checked by `MP.CA.Inv.Identity-21` and `MP.CA.Inv.Identity-23`; sessions on unmanaged devices (7 days) by `MP.CA.Inv.Condition-15`.

## How to fix

**No policy counts:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy, or change the one you have for guests:

1. **Users** > **Include** > **Guest or external users**: choose at least **B2B collaboration guest users** and **Local guest users**.
2. **Target resources:** **All resources**.
3. **Session** > **Sign-in frequency**: **Periodic reauthentication**, 1 day or less.
4. Start with **Report-only**, look at the policy impact, then set the policy to **On**. A policy in Report-only does not count.

**A policy exists but does not count:** the column Counted gives the reason, such as longer than 24 hours, not all resources, or report-only.

**A resource or platform is open:** the summary names it. Remove the exclusion, add a policy for that app, or accept the app as described above.

**Some guests are not covered:** the table says per guest which exclusion or missing assignment causes it.

See [Conditional Access adaptive session lifetime policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-session-lifetime).

<!--- Results --->
%TestResult%

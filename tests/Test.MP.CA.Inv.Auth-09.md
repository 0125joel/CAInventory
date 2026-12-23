Checks whether heuristically recognized old-school service/shared accounts fall within the campaign scope. The nudge appears only after an interactive MFA sign-in, so this matters for shared or service-like accounts that sign in interactively: they should be excluded explicitly. Exclude such accounts explicitly, as a user in excludeTargets or as a direct member of the exclusion group; Learn does not document whether a nested member of an exclusion group is honored. Name heuristic, so always confirm.

**Review question:** Can this account complete a registration prompt?

**How to read the result**
- **Passed:** Either every account whose name looks like a service or shared account and is in the campaign scope is accepted, or no such account is in scope and a person confirmed that in `CAInventory.ManualConfirmations`. Deleted targeted groups are listed but do not change the result.
- **Investigate:** Such accounts are in scope or possibly in scope (through nested groups) and not accepted. Or none is found, but nobody has confirmed it: a name does not prove that no such account is in scope. The result lists the accounts and any deleted targeted groups.
- **Skipped:** The campaign is disabled, or no users were returned. Also when data cannot be read.

**Confirming:** when no account is in scope, a person confirms it by adding `MP.CA.Inv.Auth-09=yyyy-MM-dd` to `CAInventory.ManualConfirmations`. It is valid for 365 days.

**Accepting:** to accept an account (by user id or user principal name) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Auth-09|user@domain=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `users`, `groups/{id}/members` and `transitiveMembers`; settings `CAInventory.AcceptedFindings` and `CAInventory.ManualConfirmations` (`MP.CA.Inv.Auth-09=yyyy-MM-dd`); optional setting `CAInventory.TenantId`.

**Not proven:** Accounts are recognized by name only (user name or display name containing svc, service, sa-, admin-svc, shared, room, equip, test, automation, noreply or no-reply), so the list is not exhaustive.

## How to fix

Decide for each account in the table whether a person can answer a request to register a method.

- **Service or shared account:** in the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Registration campaign**, select **Edit** and exclude it as a user, or as a direct member of an excluded group. A nested member may not be excluded.
- **A normal account of one person:** leave it in the campaign and accept it.

**You checked an item and it is as intended:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Auth-09|<user id or user principal name>=yyyy-MM-dd`. It is valid for 365 days.

**No account was found:** if you are sure that none is in scope, record it in `CAInventory.ManualConfirmations`: `MP.CA.Inv.Auth-09=yyyy-MM-dd`, with the date of the check. It is valid for 365 days.

<!--- Results --->
%TestResult%

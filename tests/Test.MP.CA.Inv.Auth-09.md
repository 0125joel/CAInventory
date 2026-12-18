Checks whether heuristically recognized old-school service/shared accounts fall within the campaign scope. The nudge appears only after an interactive MFA sign-in, so this matters for shared or service-like accounts that sign in interactively: they should be excluded explicitly. Exclude such accounts explicitly, as a user in excludeTargets or as a direct member of the exclusion group; Learn does not document whether a nested member of an exclusion group is honored. Name heuristic, so always confirm.

**Review question:** Can this account complete a registration prompt?

**How to read the result**
- **Passed:** No account whose name looks like a service or shared account is in the campaign scope, or you accepted every one that is. Deleted targeted groups are listed but do not change the result.
- **Investigate:** Such accounts are in scope or possibly in scope (through nested groups) and not accepted. The result lists the accounts and any deleted targeted groups.
- **Skipped:** The campaign is disabled, or no users were returned. Also when data cannot be read.

**Accepting:** to accept an account (by user id or user principal name) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Auth-09|user@domain=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `users`, `groups/{id}/members` and `transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** Accounts are recognized by name only (user name or display name containing svc, service, sa-, admin-svc, shared, room, equip, test, automation, noreply or no-reply), so the list is not exhaustive.

<!--- Results --->
%TestResult%

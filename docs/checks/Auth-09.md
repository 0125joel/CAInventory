# Auth-09: Possible service accounts in the registration campaign reviewed

Checks whether accounts that look like service or shared accounts are in the scope of the registration campaign. The prompt appears only after an interactive MFA sign-in, so it matters for accounts that sign in interactively.

Exclude them as a user, or as a direct member of an excluded group. Microsoft Learn does not document whether a nested member of an excluded group is honored. Accounts are found by name, so always confirm.

**Review question:** Can this account complete a registration prompt?

**What counts**
- **Confirming:** When no account is in scope, a person adds `MP.CA.Inv.Auth-09=yyyy-MM-dd` to `CAInventory.ManualConfirmations`. It is valid for 365 days.
- **Accepting:** For an account you checked, add `MP.CA.Inv.Auth-09|user@domain=yyyy-MM-dd` (user id or user principal name) to `CAInventory.AcceptedFindings`. It is valid for 365 days.
- Accepted accounts stay in the table with Accepted = Yes. When all are accepted the result is Passed. Entries that are not valid are named under the table.

**How to read the result**
- **Passed:** Every service-like account in scope is accepted. Or none is in scope and a person confirmed it. Deleted targeted groups are listed and do not change the result.
- **Investigate:** Such accounts are in scope, or possibly in scope through nested groups, and not accepted. Or none is found but nobody confirmed it. The table lists the accounts.
- **Skipped:** The campaign is disabled, no users were returned, or data could not be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `users`, `groups/{id}/members` and `transitiveMembers`, permissions `Policy.Read.All`, `User.Read.All` and `Group.Read.All`. Settings `CAInventory.AcceptedFindings` and `CAInventory.ManualConfirmations`; optional `CAInventory.TenantId`.

**Not proven:** That the list is complete. The check recognizes a user name or display name that holds svc or sa- at the start of a word, or equip, equipment, service, shared, room, test, automation, noreply or no-reply as a word of its own. The domain of a name does not count, and the user account of an agent is left out. An underscore, a digit, a dot or a hyphen separates words, so svc_backup, svcsql and test1 count, and testuser does not.

# Auth-09: Possible service accounts in the registration campaign

Lists accounts that look like service or shared accounts and are in the scope of the registration campaign, or may be through a nested group. The prompt appears only after an interactive MFA sign-in, so it matters for accounts that sign in interactively.

Exclude them as a user, or as a direct member of an excluded group. Microsoft Learn does not document whether a nested member of an excluded group is honored. Accounts are found by name, so always confirm.

**Review question:** Can this account complete a registration prompt?

**How to read the result**
- **Skipped (Inventory, not a control):** The table lists the accounts with a service-like name that are, or through a nested group may be, in the registration campaign. When none is, the summary says so. When the campaign is off, the summary says so and nothing is listed. Deleted targeted groups are listed below the table.
- **Investigate:** The campaign could not be read, or no users were returned.

**What counts**
- Nothing counts as a pass or a fail. A name does not prove that no service account is in the campaign, so the result only lists.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `users`, `groups/{id}/members` and `transitiveMembers`, permissions `Policy.Read.All`, `User.Read.All` and `Group.Read.All`. Optional setting `CAInventory.TenantId`.

**Not proven:** That the list is complete. The check recognizes a user name or display name that holds svc or sa- at the start of a word, or equip, equipment, service, shared, room, test, automation, noreply or no-reply as a word of its own. The domain of a name does not count, and the user account of an agent is left out. An underscore, a digit, a dot or a hyphen separates words, so svc_backup, svcsql and test1 count, and testuser does not.

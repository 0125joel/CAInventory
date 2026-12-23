Aggregates the exclusions in the CA policies: user, group, role and application exclusions. The technical scope is readable, the legitimacy usually isn't. Record owner, reason, end date, and approval per exclusion; without that metadata an exclusion is a finding.

**How to read the result**
- **Passed:** no policy that is on excludes users, groups or roles, or every exclusion is accounted for: a configured emergency account, the Directory Synchronization Accounts role or its holders, a group without other members or that no longer exists, a group in an active access review, a custom role or a role that no longer exists (neither excludes anyone), or an object you accepted in `CAInventory.AcceptedFindings`. Excluded guest and external user types are listed in the table, not judged here: they never count as not accounted for, and MP.CA.Inv.Identity-21 and MP.CA.Inv.Identity-23 judge MFA for them. A group in an access review counts only when the review covers everyone in the group: a review of inactive users only, or of guests only, does not.
- **Failed:** a policy that is on excludes a user, group or role that nothing accounts for. The table lists each policy with the excluded users, groups, roles, guest types and apps by name (at most 20 policies, and names for the first 60 objects), and which ones are not accounted for. To accept one, document it and add `MP.CA.Inv.Govern-01|<id or name>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`. It is valid for 365 days: CIS asks to review exclusions every year.
- **Skipped:** The only exclusions left are permanent Global Administrators and no emergency accounts are configured. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when a policy has an unknown state or incomplete conditions, or a Graph read fails (for example the emergency accounts or the Directory Synchronization Accounts holders), and no exclusion is proven to be unaccounted for. An exclusion that could only be judged with that read is not counted as unaccounted for; the result names how many items could not be checked.

**Needs:** Graph (`identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers`, role assignments, `identityGovernance/accessReviews/definitions` with `AccessReview.Read.All`); optionally `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, `CAInventory.AcceptedFindings` and `CAInventory.TenantId`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** exception owner, reason and approval are not read; an accepted object only records that you reviewed it. MP.CA.Inv.Foundation-12 judges the excluded applications, and MP.CA.Inv.Emergency-03 whether the emergency accounts are excluded.

## How to fix

Go through the exclusions in the table that nothing accounts for. For each one:

- **No longer needed:** remove it from the policy.
- **Needed, and a group:** set up an access review that covers everyone in the group and repeats. The check then counts it as accounted for.
- **Needed, and a single user:** put the user in a group with a review. That is easier to manage than loose users.
- **Needed, and a role:** everyone who gets the role later skips the policy too. Exclude a group with a review instead, or accept the role.
- **Checked and written down:** record the owner, the reason and the end date in your own documentation, and accept it.

**You checked an item and it is as intended:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Govern-01|<id or name>=yyyy-MM-dd`. It is valid for 365 days.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Manage users excluded from Conditional Access policies](https://learn.microsoft.com/en-us/entra/id-governance/conditional-access-exclusion).

<!--- Results --->
%TestResult%

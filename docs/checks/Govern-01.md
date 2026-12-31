# Govern-01: Every exclusion in CA is accounted for

Aggregates the exclusions in the CA policies: user, group, role and application exclusions. The technical scope is readable, the legitimacy usually isn't. Record owner, reason, end date, and approval per exclusion; without that metadata an exclusion is a finding.

**How to read the result**
- **Passed:** No policy that is on excludes users, groups or roles, or every exclusion is accounted for. See "What counts".
- **Failed:** A policy that is on excludes a user, group or role that nothing accounts for. One table lists each policy with its excluded users, groups, roles, guest types and apps by name; an application filter that leaves apps out is shown with its rule. A second table lists each excluded object, what the check found and the policies that exclude it. A table shows at most 20 rows, and names are read for the first 60 objects. The raw data lists everything.
- **Investigate:** The only exclusions left are Global Administrators that could be an emergency account and no emergency accounts are configured. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.
  - Also when a policy has no state or incomplete conditions, or a Graph read fails (for example the emergency accounts or the Directory Synchronization Accounts holders), and no exclusion is proven to be unaccounted for.
  - An exclusion that could only be judged with that read is not counted as unaccounted for. The finding names how many items could not be checked.
- **Investigate:** A policy has a state that this pack does not know, and an exclusion in it decides the result.

**What counts** as accounted for:
- A configured emergency account.
- The Directory Synchronization Accounts role or its holders.
- A group without other members, or a group that no longer exists.
- A group in an active access review. The review must cover everyone in the group: a review of inactive users only, or of guests only, does not count.
- A custom role or a role that no longer exists, because neither excludes anyone.
- An object you accepted in `CAInventory.AcceptedFindings`. To accept one, document it and add `MP.CA.Inv.Govern-01|<id or name>=yyyy-MM-dd`. It is valid for 365 days: CIS asks to review exclusions every year.

Excluded guest and external user types are listed in the table, not judged here. They never count as not accounted for, and MP.CA.Inv.Identity-21 and MP.CA.Inv.Identity-23 judge MFA for them.

**Needs:** Graph (`identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers`, role assignments, `identityGovernance/accessReviews/definitions` with `AccessReview.Read.All`); optionally `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, `CAInventory.AcceptedFindings` and `CAInventory.TenantId`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** exception owner, reason and approval are not read; an accepted object only records that you reviewed it. MP.CA.Inv.Foundation-12 judges the excluded applications, and MP.CA.Inv.Emergency-03 whether the emergency accounts are excluded.

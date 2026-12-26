# Emergency-03: Break-glass excluded from CA

Checks whether the emergency account is explicitly excluded from every CA policy that can block or restrict a sign-in. Without that exclusion, a policy can block the account at exactly the moment you need it.

These policies do not need the exclusion: policies in report-only, because they block nothing; policies that act only on an authentication context or a user action; policies with None as target resource; and policies that do not include the account, for example because they apply only to guests, agents, workload identities or a group the account is not in.

**How to read the result**
- **Passed:** every configured emergency account is excluded, directly, through a role it holds or through a group (including nested membership), from every enabled sign-in-restricting policy that includes it (all users, the account itself, a group it is a member of, or any directory role).
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn); no enabled sign-in-restricting policy exists; no such policy includes an emergency account. Also when a Graph read fails and no gap is proven: a group or role that cannot be read is named, and a gap in another policy is still reported. A skip with nothing in the tenant to judge is marked Nothing to judge (V7, 26 December 2026), so a rollout wave does not wait for it.
- **Failed:** an account is not excluded from such a policy. A group or role that could not be read does not hide this; the finding says how many policy checks could not be made.

**Needs:** Graph (`identity/conditionalAccess/policies`, `users/{id}`, `groups/{id}/transitiveMembers`, active role assignments for excluded roles). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The table lists each account and the policy it is not excluded from. A passed result shows how many policies each account is excluded from.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** report-only and context/action-only policies are not assessed. Role inclusions are not resolved: a policy that includes any built-in directory role counts as including the account. When such a policy names only other roles than Global Administrator, the table says that it applies as soon as the account has one of them. A policy without a user include ('None', agent users, guests only) counts as not including the account, also when Graph returns no agent fields.

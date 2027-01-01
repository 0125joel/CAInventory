# Condition-21: Users with an elevated insider risk are blocked

Checks whether every enabled user is blocked by a Conditional Access policy when the insider risk of that user is elevated. Microsoft Learn describes this as the template for insider risk: all users, all resources, insider risk Elevated, block access. Learn also recommends it as a high priority in the insider risk recommendation. The Microsoft Purview quick setup blocks only Office 365, so doing less than the template is not proven wrong: it is judged as Investigate.

Insider risk is set per user by Adaptive Protection in Microsoft Purview, for example after a suspicious data exfiltration. A policy with this condition blocks such a user from signing in while the level stays elevated.

**How to read the result**
- **Passed:** Every enabled user is covered by a policy that is on, blocks at insider risk Elevated, targets all resources without an app left out and has no other condition. A block at every sign-in covers a user too. Only emergency accounts and holders of Directory Synchronization Accounts may be left out. The result says that Adaptive Protection is not read.
- **Failed:** No policy that is on blocks at insider risk Elevated, or a user is not covered by one that does. The table names every policy with an insider risk condition, the state and why it does not count. Off and report-only policies are named as ready to switch on. The fix creates a policy with the values of the Learn template, and starts with turning on Adaptive Protection.
- **Investigate:** A policy that is on acts on elevated insider risk but does less than the template, and every user is covered by such policies: the table says what it does less. A person decides whether that is enough. Also when a read that decides about a user failed, or when the policies could not be read.
- **Skipped:** The tenant has no Entra ID P2 or no Insider Risk Management plan (`INSIDER_RISK`).

**What counts**
- A policy counts for insider risk when its insider risk condition holds `elevated`. The condition is a flags value: Graph returns one string such as `minor,elevated`, and the pack reads each value. A policy with only minor or moderate does not count.
- A policy for only an authentication context, or for None as resource, does not count: it applies to no ordinary sign-in.
- A policy counts fully when it is on, blocks, targets all resources without an app left out or by filter, applies to all modern clients, and has no condition except insider risk. Any other condition (a location, a device platform, chosen apps, another grant) makes it do less, and the table names the condition.
- A user is covered as described in "Covered per user" in `docs/test-sources.md`: a policy for all users with the template exclusions, a policy for a group together with one for the rest, or a block at every sign-in.
- The external user types that the Learn template leaves out (B2B direct connect, service provider and other external users) have no user object in the tenant, so they are not counted.

**Fix values:** Users include All users; Users exclude Emergency accounts, B2B direct connect users, Service provider users and Other external users; Target resources All resources; Conditions > Insider risk Elevated; Grant Block access. The first step is turning on Adaptive Protection in the Microsoft Purview portal (Insider Risk Management > Adaptive protection). A policy that is on is never changed by the fix: a policy that does less stays as it is, and a new one is created next to it.

**Needs:** Graph `identity/conditionalAccess/policies` (beta, and v1.0, permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`), the role assignments (`RoleManagement.Read.Directory`) and `subscribedSkus` (`Organization.Read.All`) for the license.

**Not proven:** Whether Adaptive Protection is on in Microsoft Purview and gives users an insider risk level. Without it the policy blocks nobody. No Graph permission to read that setting is known, so the pack does not read it.

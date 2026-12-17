Checks whether the emergency account is explicitly excluded from every CA policy that can block or restrict a sign-in. Report-only policies block nothing and do not need to exclude the emergency account; policies that only act on an authentication context or a user action likewise don't. Neither does a policy that does not include the account: one aimed at agent identities or agent users, only at guests or external users, only at workload identities, or at a group the account is not in can never apply to it. If not, a policy can block your emergency account at exactly the moment you need it.

**Review question:** Is this emergency account excluded from everything that can block a sign-in?

**How to read the result**
- **Passed:** every configured emergency account is excluded, directly or through a group (including nested membership), from every enabled sign-in-restricting policy that includes it (all users, the account itself, a group it is a member of, or any directory role).
- **Investigate:** the only gaps are in policies that also use role exclusions, which need confirmation.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn); no enabled sign-in-restricting policy exists; no such policy includes an emergency account. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** an account is not excluded from such a policy that has no role exclusions.

**Needs:** Graph (`identity/conditionalAccess/policies`, `users/{id}`, `groups/{id}/transitiveMembers`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result lists each account and policy it is not excluded from. A passed result shows how many policies each account is excluded from.

**Not proven:** report-only and context/action-only policies are not assessed; role exclusions are not resolved. Role inclusions are not resolved either: a policy that includes any directory role counts as including the account, because emergency accounts hold Global Administrator. A policy without a user include ('None', agent users, guests only) counts as not including the account, also when Graph returns no agent fields.

<!--- Results --->
%TestResult%

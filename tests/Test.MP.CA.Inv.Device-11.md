Compares per platform who falls under a CA policy that enforces app protection with who falls under an assigned app protection policy. Where Device-09 only checks whether a policy exists and whether something is assigned, this check counts whether the target audience is actually covered: a policy on all users next to a policy only assigned to a pilot group blocks everyone outside it on iOS and Android. The criterion isn't equality of groups but coverage in one direction, since broader policy than the CA scope is fine. Policies with 'one of the selected controls' don't count, except in the migration state where only approved client app remains as the alternative. Roles are expanded to the users who actively hold them. Disabled accounts are left out, because they cannot sign in.

**Review question:** Do all users of this CA policy fall under an app protection policy?

**How to read the result**
- **Passed:** no non-disabled CA policy requires app protection as a mandatory grant, or every mandatory iOS/Android policy combination has its measured target users inside an assigned app protection policy. Also Passed when users are only let in because the policy still accepts an approved client app; the result names those policies.
- **Failed:** a mandatory combination has uncovered target users or no assigned protection. A policy and platform that could not be read does not hide this; the result says how many were not checked.
- **Skipped:** the Intune Plan 1 capability was not detected, or the policies requiring app protection only target platforms other than iOS and Android. Also when data cannot be read for a policy and platform and no other one fails.
- **Investigate:** uncovered users may be guests that the policy excludes, which the user type alone cannot tell. Not in the migration state: there nobody is blocked, so uncovered and possible guests are listed as not blocked.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `users` (with `accountEnabled`), `groups/{id}/transitiveMembers`, active role assignments for targeted roles, and the iOS and Android `managedAppProtections` with assignments; `CAInventory.TenantId` (optional).

**Not proven:** nested group interpretation and collection completeness remain limitations. Whether a disabled account is enabled again later is not judged.

<!--- Results --->
%TestResult%

# Device-15: App protection required on iOS and Android

Checks whether every enabled member needs an app protection policy on iOS and on Android, for all resources ([Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-approved-app-or-app-protection)). Zero Trust test 24827 asks only that such a policy is on; this check looks at who it reaches.

Company data on a phone then stays in apps that Intune protects, also on a phone that the organization does not manage.

**Which users:** members. Guests are left out, also local ones, because the policy of the fix excludes them, and app protection is not supported for external users (see `MP.CA.Inv.Identity-24`).

**How to read the result**
- **Passed:** Every enabled member is covered on iOS and on Android, for all resources. Also when there is no enabled member: nobody needs to be judged.
- **Failed:** No policy that is on asks for app protection, or a platform or client app has no policy for all resources. The summary and the fact **Open** name the platform and the resources that are open. Also when a user is not covered. An approved client app or a compliant device alone is not enough.
- **Investigate:** The policies, the users or the groups could not be read, and nothing proves a gap. A gap that was proven before a read failed stays Failed.

**What counts**
- The policy is on, and it blocks, or it asks for app protection (`compliantApplication`) and nothing else can replace it. An approved client app is counted only together with app protection (**Require one of the selected controls**, for app protection or an approved client app). Compliant device with app protection in **Require one of the selected controls** does not count.
- The policy applies to browsers or to mobile apps and desktop clients. A policy for legacy clients only counts for no client. A policy for an authentication context only, or for no sign-in, does not count.
- A policy with a location, risk, device filter or authentication flow condition applies to only part of the sign-ins and does not count.
- Platforms are split per policy: a policy for iOS and a policy for Android count together, and every other platform is ignored. A browser policy and an apps policy count together per platform, as `MP.CA.Inv.Device-14` does.
- A resource that a policy excludes must be covered by another policy. Only an app accepted in `CAInventory.AcceptedFindings` as `MP.CA.Inv.Device-15|<app id>=yyyy-MM-dd` may be left out.
- A compliant device alone does not count: Microsoft asks for app protection first and adds the compliant device on top ([Common security policies](https://learn.microsoft.com/security/zero-trust/zero-trust-identity-device-access-policies-common)).
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out.

**Needs:** Microsoft Entra ID P1 and Intune. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and, for policies on roles, `roleManagement/directory/roleAssignmentScheduleInstances` (`RoleManagement.Read.Directory`). `subscribedSkus` (`Organization.Read.All`) shows the licenses.

**Not proven:**
- The platform of a sign-in is read from what the app says, and it can be faked. Blocking unknown platforms is `MP.CA.Inv.Device-12`; requiring a managed device is `MP.CA.Inv.Device-14`.
- Whether Intune has the app protection policies behind the grant: see `MP.CA.Inv.Device-09` and `MP.CA.Inv.Device-11`.
- Guests and external users: see `MP.CA.Inv.Identity-24`.
- Windows and other platforms, which this check does not judge.

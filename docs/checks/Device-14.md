# Device-14: Managed device required for all users

Checks whether every enabled internal user can only get in from a managed device, for all resources (Microsoft template "Require device compliance", Zero Trust Assessment test 21892, CIS 5.2.2.9). A managed device is one that is compliant or Microsoft Entra hybrid joined.

A stolen password or a tricked MFA approval then opens no company data on the device of the attacker (MITRE ATT&CK T1078.004, mitigation M1036).

**Which users:** members and local guests. External users are left out: Microsoft Learn advises against a device requirement for them, unless you trust the devices of their home tenant (see `MP.CA.Inv.Identity-20`).

**How to read the result**
- **Passed:** Every enabled internal user is covered by policies that count.
- **Failed:** At least one internal user is not covered, or no policy for all resources counts. The finding names the resources or platforms that are open, and per policy why it does not count. App protection alone is Failed; `MP.CA.Inv.Device-11` judges app protection on mobile devices.
- **Investigate:** The users are covered only when a policy counts whose device filter may leave out some unmanaged devices. The table shows the rule.
- **Skipped:** The policies, users, group members, role definitions or role holders could not be read, and nothing proves a gap. Also when there is no enabled internal user, or when no emergency accounts are configured and only permanent Global Administrators are uncovered.

**What counts**
- The policy is on, applies to all modern clients, and requires a compliant or hybrid joined device, or blocks. A policy that accepts MFA or app protection instead (**Require one of the selected controls**) does not count, because the device is then not required.
- A policy with a location, risk, client app or authentication flow condition applies to only part of the sign-ins and does not count. Policies per device platform do count together when they leave no platform out, unknown platforms included.
- A resource that one policy excludes must be covered by another. When one policy excludes Office 365 and another excludes an app, that app must be covered both as part of Office 365 and as an app outside it, because Microsoft Learn does not list the app ids of the suite. Two groups of apps can also share an app: the Azure portal is part of Microsoft Admin Portals and of the Windows Azure Service Management API. When one policy excludes the first group and another policy the second, the portal must be covered as well. A user for whom that is not proven makes the result Skipped.
- The apps that Microsoft Learn recommends to exclude may be left out: Subscription Activation (`45a330b1-b1ec-4cc1-9161-9f03992aa49f`) and the two Microsoft Defender mobile services (`a0e84e36-b067-4d5c-ab4a-3db38e598ae2` and `e724aa31-0f56-4018-b8be-f8cb82ca1196`). You can accept another app in `CAInventory.AcceptedFindings` as `MP.CA.Inv.Device-14|<app id>=yyyy-MM-dd`, with the app id as the policy has it (`Office365` for the whole suite). CIS 5.2.2.9 allows documented exclusions that are reviewed every year. The finding keeps naming an accepted app.
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- Conditional Access does not support custom roles (Microsoft Learn), so such a role in a policy includes and excludes nobody.

**Needs:** Microsoft Entra ID P1, and Intune or hybrid join to have managed devices. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and, for policies on roles, `roleManagement/directory/roleAssignmentScheduleInstances` (`RoleManagement.Read.Directory`). Optional: `SigninLogs` in Log Analytics, for the number of successful interactive sign-ins of members from a device that is not managed. It never changes the result, and is left out when no policy could count.

**Not proven:** Whether a managed device is really secure (see `MP.CA.Inv.Device-02` to `Device-05`). A token or session that is stolen from a managed device after the sign-in: it can carry the proof of that device. `MP.CA.Inv.Condition-04` looks at token protection. Access by external users, workload identities and agents. Sign-ins of legacy clients (see `MP.CA.Inv.Condition-10`).

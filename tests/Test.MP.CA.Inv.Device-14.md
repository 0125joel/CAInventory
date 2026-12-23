Checks whether every enabled internal user can only get in from a managed device, for all resources (Microsoft template "Require device compliance", Zero Trust Assessment test 21892, CIS 5.2.2.9). A managed device is one that is compliant or Microsoft Entra hybrid joined.

A stolen password or a tricked MFA approval then opens no company data on the device of the attacker (MITRE ATT&CK T1078.004, mitigation M1036).

**Which users:** members and local guests. External users are left out: Microsoft Learn advises against a device requirement for them, unless you trust the devices of their home tenant (see `MP.CA.Inv.Identity-20`).

**How to read the result**
- **Passed:** Every enabled internal user is covered by policies that count.
- **Failed:** At least one internal user is not covered, or no policy for all resources counts. The summary names the resources or platforms that are open and the policies that were not counted. App protection alone is Failed; `MP.CA.Inv.Device-11` judges app protection on mobile devices.
- **Investigate:** The users are covered only when a policy counts whose device filter may leave out some unmanaged devices. The table shows the rule.
- **Skipped:** The policies, users, group members, role definitions or role holders could not be read, and nothing proves a gap. Also when there is no enabled internal user, or when no emergency accounts are configured and only permanent Global Administrators are uncovered.

**What counts**
- The policy is on, applies to all modern clients, and requires a compliant or hybrid joined device, or blocks. A policy that accepts MFA or app protection instead (**Require one of the selected controls**) does not count, because the device is then not required.
- A policy with a location, risk, client app or authentication flow condition applies to only part of the sign-ins and does not count. Policies per device platform do count together when they leave no platform out, unknown platforms included.
- A resource that one policy excludes must be covered by another. When one policy excludes Office 365 and another excludes an app, that app must be covered both as part of Office 365 and as an app outside it, because Microsoft Learn does not list the app ids of the suite. A user for whom that is not proven makes the result Skipped.
- The apps that Microsoft Learn recommends to exclude may be left out: Subscription Activation (`45a330b1-b1ec-4cc1-9161-9f03992aa49f`) and the two Microsoft Defender mobile services (`a0e84e36-b067-4d5c-ab4a-3db38e598ae2` and `e724aa31-0f56-4018-b8be-f8cb82ca1196`). You can accept another app in `CAInventory.AcceptedFindings` as `MP.CA.Inv.Device-14|<app id>=yyyy-MM-dd`, with the app id as the policy has it (`Office365` for the whole suite). CIS 5.2.2.9 allows documented exclusions that are reviewed every year. The summary keeps naming an accepted app.
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- Conditional Access does not support custom roles (Microsoft Learn), so such a role in a policy includes and excludes nobody.

**Needs:** Microsoft Entra ID P1, and Intune or hybrid join to have managed devices. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`) and, for policies on roles, `roleManagement/directory/roleAssignmentScheduleInstances` (`RoleManagement.Read.Directory`). Optional: `SigninLogs` in Log Analytics, for one sentence about successful interactive sign-ins of members from a device that is not managed. It never changes the result, and is left out when no policy could count.

**Not proven:** Whether a managed device is really secure (see `MP.CA.Inv.Device-02` to `Device-05`). A token or session that is stolen from a managed device after the sign-in: it can carry the proof of that device. `MP.CA.Inv.Condition-04` looks at token protection. Access by external users, workload identities and agents. Sign-ins of legacy clients (see `MP.CA.Inv.Condition-10`).

## How to fix

This is a large change for users: whoever has no managed device loses access. Do it in steps.

1. Enroll the devices in Intune, or join them hybrid, and assign a compliance policy per platform. `MP.CA.Inv.Device-01` to `Device-06` look at that part.
2. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy for **All users** and **All resources**. Exclude your emergency accounts, and guest and external users.
3. **Grant:** select **Require device to be marked as compliant** and **Require Microsoft Entra hybrid joined device**, with **Require one of the selected controls**. Do not add MFA or app protection to that same choice.
4. Start with **Report-only** and see who would lose access. On macOS, iOS and Android, users can get a certificate prompt while such a policy is in Report-only.
5. Set the policy to **On**, per group if needed. The check passes when every internal user is covered.

**Only part of the resources or platforms is covered:** the summary names what is open. Remove the exclusion, add a policy for that app or platform, or accept the app as described above. For platforms you do not support, block access for **Any device** and exclude the platforms you do support.

**Investigate:** the device filter in the table may leave out unmanaged devices. Remove the filter, or use a rule that keeps every unmanaged device in scope: `device.isCompliant -ne True -and device.trustType -ne "ServerAD"`.

**Some users are not covered:** the table says per user which exclusion or missing assignment causes it. A custom role, or a role on an administrative unit, does not bring anyone under a policy: include those users or a group instead.

If managed devices for everyone are not possible yet, start with the administrators (`MP.CA.Inv.Device-13`) and use app protection on mobile devices (`MP.CA.Inv.Device-11`). This check then stays Failed.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Require device compliance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-compliance).

<!--- Results --->
%TestResult%

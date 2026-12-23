Checks whether everyone who actively holds an administrator role can only get in from a managed device, for all resources. A managed device is one that is compliant or Microsoft Entra hybrid joined.

A stolen password or a tricked MFA approval of an administrator then opens nothing on the device of the attacker (MITRE ATT&CK T1078.004, mitigation M1036).

**Which administrators:** the 14 roles that the Microsoft template for administrators names as the minimum (`config/admin-roles.json`), and every role that Microsoft labels as privileged, custom roles included (Zero Trust Assessment test 21830 uses that label). An assignment counts on any scope: the whole tenant, an administrative unit or one application.

**How to read the result**
- **Passed:** Every enabled user who actively holds such a role, directly or through a group, is covered by policies that count.
- **Failed:** At least one of these administrators is not covered, or no policy for all resources counts. The summary names the roles with uncovered holders, the resources or platforms that are open, and the policies that were not counted. Holders of other roles are listed as Not judged and do not decide.
- **Investigate:** The administrators are covered only when a policy counts whose device filter may leave out some unmanaged devices. The table shows the rule.
- **Skipped:** The policies, users, role assignments or role definitions could not be read, and nothing proves a gap. Also when no enabled internal user holds such a role, or when no emergency accounts are configured and only permanent Global Administrators are uncovered.

**What counts**
- The policy is on, applies to all modern clients, and requires a compliant or hybrid joined device, or blocks. A policy that accepts MFA or app protection instead (**Require one of the selected controls**) does not count, because the device is then not required.
- A policy with a location, risk, client app or authentication flow condition applies to only part of the sign-ins and does not count. Policies per device platform do count together when they leave no platform out, unknown platforms included.
- A resource that one policy excludes must be covered by another. When one policy excludes Office 365 and another excludes an app, that app must be covered both as part of Office 365 and as an app outside it, because Microsoft Learn does not list the app ids of the suite. A user for whom that is not proven makes the result Skipped.
- The apps that Microsoft Learn recommends to exclude may be left out: Subscription Activation (`45a330b1-b1ec-4cc1-9161-9f03992aa49f`) and the two Microsoft Defender mobile services (`a0e84e36-b067-4d5c-ab4a-3db38e598ae2` and `e724aa31-0f56-4018-b8be-f8cb82ca1196`). You can accept another app in `CAInventory.AcceptedFindings` as `MP.CA.Inv.Device-13|<app id>=yyyy-MM-dd`, with the app id as the policy has it (`Office365` for the whole suite). CIS 5.2.2.9 allows documented exclusions that are reviewed every year. The summary keeps naming an accepted app.
- Only configured emergency accounts and holders of Directory Synchronization Accounts may be left out; the table lists them as Allowed.
- A policy on directory roles does not apply to custom roles or to a role on an administrative unit (Microsoft Learn). Those administrators are covered only through all users, a group or their own account.

External users with such a role are counted in the summary and not judged here: see `MP.CA.Inv.Identity-25` and `MP.CA.Inv.Identity-20`.

**Needs:** Microsoft Entra ID P1, and Intune or hybrid join to have managed devices. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`), `roleManagement/directory/roleDefinitions` (beta) and `roleManagement/directory/roleAssignmentScheduleInstances` or `roleAssignments` (`RoleManagement.Read.Directory`), `users` (`User.Read.All`) and `groups/{id}/transitiveMembers` (`Group.Read.All`). Optional: `SigninLogs` in Log Analytics, for one sentence about successful interactive sign-ins of these administrators from a device that is not managed. It never changes the result, and is left out when there are more than 500 administrators or when no policy could count.

**Not proven:** Whether the device is really secure (see `MP.CA.Inv.Device-02` to `Device-05`). A token or session that is stolen from a managed device after the sign-in: it can carry the proof of that device. `MP.CA.Inv.Condition-04` looks at token protection. Eligible roles until they are activated. The use of a privileged access workstation. Roles in Azure, Intune, Exchange or other services outside Microsoft Entra.

## How to fix

Make sure first that every administrator has a compliant or hybrid joined device. Otherwise this policy locks them out.

**No policy counts:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy:

1. **Users:** include **Directory roles** and choose at least the 14 roles, or include all users or a group with your administrators. Exclude your emergency accounts.
2. **Target resources:** **All resources**.
3. **Grant:** select **Require device to be marked as compliant** and **Require Microsoft Entra hybrid joined device**, with **Require one of the selected controls**. Do not add MFA to that same choice; require MFA in its own policy.
4. Start with **Report-only**, look at the policy impact, then set the policy to **On**. A policy in Report-only does not count.

**Some administrators are not covered:** the table says per user which exclusion or missing assignment causes it. For someone with only a custom role or a role on an administrative unit, include the user or a group. Or remove a role that is no longer needed.

**Only part of the resources or platforms is covered:** the summary names what is open. Remove the exclusion, add a policy for that app or platform, or accept the app as described above. For platforms you do not support, block access for **Any device** and exclude the platforms you do support.

**Investigate:** the device filter in the table may leave out unmanaged devices. Remove the filter, or use a rule that keeps every unmanaged device in scope: `device.isCompliant -ne True -and device.trustType -ne "ServerAD"`.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Require a compliant or hybrid joined device for administrators](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-alt-admin-device-compliand-hybrid).

<!--- Results --->
%TestResult%

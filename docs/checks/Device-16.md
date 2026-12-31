# Device-16: Administration only from chosen workstations

Checks whether every enabled internal administrator can reach the Microsoft Admin Portals and the Windows Azure Service Management API only from a workstation that is set aside for administration ([Microsoft Learn](https://learn.microsoft.com/security/zero-trust/adopt/implement-privileged-access-enforce)). The check reads the device filter of each policy that blocks these apps ([Filter for devices](https://learn.microsoft.com/entra/identity/conditional-access/concept-condition-filters-for-devices)). It judges a device filter on three devices: one that is not registered, an ordinary compliant company device that is joined to Microsoft Entra ID, and the same device when it is hybrid joined.

Device-13 asks for a managed device. This check narrows that to the devices that carry a mark, `extensionAttribute1` set to `SAW`, and asks for a block that stops every other device.

**Which administrators:** the enabled internal users with one of the administrator roles of `config/admin-roles.json`, or another privileged role, who actively hold it. Guests and other external users are left out and judged by `MP.CA.Inv.Identity-25` and `MP.CA.Inv.Identity-20`. Eligible roles count once they are activated.

**How to read the result**
- **Passed:** Every administrator is covered for both app groups by a block that is on and stops a device that is not registered and an ordinary compliant device. Also when no internal administrator is active: nobody needs to be judged.
- **Failed:** No policy that is on limits administration to chosen workstations, or an app of the admin portals or of the management API is open. The fact **Open** names the apps that no policy that is on holds. Also when an administrator is not covered by a policy that is on. A block that also lets in an ordinary compliant device, or a device that is not registered, does not count.
- **Investigate:** A device filter with a rule on a property that the check does not know (for example `displayName` or `enrollmentProfileName`) can only be judged by a person. The table shows the rule. Also when the policies, the users or the roles could not be read, and nothing proves a gap.

**What counts**
- The policy is a block, it is on, and it applies to browsers or to mobile apps and desktop clients. A policy for legacy clients only does not count.
- It reaches at least one of the two app groups, and every app of both groups must be held by a policy that is on.
- The device filter is judged per policy. **Sure**: the policy applies to all three devices. **No**: it does not apply to one of them, so the policy lets that device in. **Judge**: a rule of which a person must judge the result.
- A policy with a location, risk or other condition that narrows the sign-ins does not count. A block without a device filter counts for every device, and is never named as a policy to switch on.
- A policy that leaves out compliant or hybrid joined devices with the old device state condition does not count.
- Report-only and off policies are shown in the table and never counted. A report-only or off block with a device filter that holds every app of both groups and covers every administrator is named as ready to switch on.

**Needs:** Microsoft Entra ID P1. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`), `users` (`User.Read.All`), `groups/{id}/transitiveMembers` (`Group.Read.All`), `roleManagement/directory/roleAssignmentScheduleInstances` (`RoleManagement.Read.Directory`) and the apps of the groups (`Application.Read.All`).

**Not proven:**
- Whether the devices with the mark are really hardened workstations, and who may change the mark. The check reads the mark only in the rule, not on the devices.
- Eligible administrators until they activate their role, because Conditional Access does not see them before that.
- With the include form and an extension attribute, Learn says that the rule is applied to a device that is not in Intune only when it is compliant or hybrid joined. So `MP.CA.Inv.Device-13` has to pass as well.

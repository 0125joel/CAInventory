A protected action ties an authentication context to a permission, so someone must first satisfy a Conditional Access policy before they can perform the action. Microsoft lists Conditional Access policy management among the supported protected actions: whoever can change CA can turn off every other control, and that permission isn't tied to a role but to whoever holds it through whatever path. The check looks at every action that creates, updates or deletes a Conditional Access policy, and at the three actions that change the authentication context of a protected action: whoever holds those can take the protection away first. Each action needs a context, each context needs an enabled policy that asks for extra verification, and that policy must reach everyone who can perform the action.

**How this stops the attack:** An attacker who takes over an account with a management role may try to change or remove Conditional Access policies (MITRE ATT&CK T1556.009). With a protected action the session of the account is not enough: the attacker also has to pass the stronger requirement at the moment of the change.

**Extra verification** is one of: a passwordless or phishing-resistant authentication strength (built-in, or a custom one with only such methods), a sign-in frequency of every time or shorter than the 90 days Microsoft Entra ID uses by default, a compliant or hybrid joined device, or a block. Plain MFA is already the norm for administrators, so it does not count. A policy narrowed by locations, risk, client apps or authentication flows does not count, and neither does a strength or sign-in frequency behind a device filter. Policies limited to device platforms count together when no platform is left out. A device requirement or block with a device filter that leaves part of the unmanaged devices out, or that uses a property this pack cannot judge (such as an extension attribute for a privileged access workstation), needs a person.

**Who must be covered:** every enabled user, external users included, who actively holds an enabled role that can change Conditional Access policies (or the authentication context of protected actions), custom roles included, on any scope. Conditional Access does not apply policies on directory roles to custom roles or roles scoped to an administrative unit, so include those users, a group or all users. Configured emergency accounts and Directory Synchronization Accounts may be left out. Named location actions are shown but not judged.

**Review question:** Do you want to require extra verification before someone changes CA policy?

**How to read the result**
- **Passed:** Every action has an authentication context with an enabled policy that asks for extra verification and covers everyone who can perform the action.
- **Failed:** An action has no context, a context has no enabled policy (report-only and disabled policies do not count), the policies ask for no extra verification, or someone who can perform the action is not covered.
- **Investigate:** Someone is only covered by a device requirement or block whose device filter a person must judge.
- **Skipped:** No Entra ID P1. Also when no attachable CA actions are returned, when one of the three policy actions or the three context actions is missing and nothing proves a gap, the licenses, actions, policies, roles or role holders cannot be read, or the authentication strengths cannot be read or are returned without their combinations and nothing else proves the action. Also when no emergency accounts are configured and every uncovered user is a permanent Global Administrator, because that may be an emergency account.

**Needs:** Graph `subscribedSkus`, beta `roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions` and `roleManagement/directory/roleDefinitions`, Conditional Access policies, authentication contexts and strengths, active role assignments, users and group members. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Apps that change policies with application permissions (no user signs in, so no protected action applies), partners with delegated administration, and whether the people can meet the policy. `MP.CA.Inv.Foundation-15` finds a policy that points to a context that no longer exists. `MP.CA.Inv.Identity-11` covers PIM activation.

## How to fix

Build this in this order. An action that points to a context without a policy is not protected.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Authentication context** and create a context.
2. Create a policy for that context:
   - **Users:** all users, or a group with everyone who can change policies. A policy on directory roles does not reach people with a custom role or a role on an administrative unit. Exclude your emergency accounts.
   - **Target resources** > **Authentication context**: the new context.
   - **Grant:** the **Phishing-resistant MFA** strength. A sign-in frequency of **Every time** or a managed device counts too.
3. Check that these people can meet it, then set the policy to **On**.
4. Go to **Entra ID** > **Roles & admins** > **Protected actions**, select **Add protected actions**, choose the context and select the actions from the table: creating, updating and deleting policies, and the three that change an authentication context.

**The action has a context, but it still fails:** the result names the context and the reason. No policy is on for it: set the policy to **On**. The policy is narrowed: remove the condition. It asks only for MFA: ask for a passwordless or phishing-resistant strength. Someone is not covered: include that person or a group.

**Investigate:** a person is covered only by a device requirement or block with a device filter. Check that every device outside the filter is one you do not want to use for this work, or add a passwordless or phishing-resistant strength.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Add, test or remove protected actions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-add).

<!--- Results --->
%TestResult%

Finds enabled policies that include all users and exclude nobody. Your emergency accounts then fall under the policy too, so one mistake in it can lock everyone out, with no account left to repair it. The check looks only at policies that can stop a normal sign-in: policies in report-only, policies for legacy authentication only, and policies that apply only to an authentication context or user action do not count.

**Review question:** Is it deliberate that this policy excludes no one?

**How to read the result**
- **Passed:** No enabled sign-in-restricting policy includes All users with zero excluded users, groups and built-in roles. Legacy-only policies are not counted.
- **Skipped:** Data cannot be read.
- **Failed:** Such a policy exists and every account is in scope.

**Needs:** Graph `identity/conditionalAccess/policies`. Maester settings `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** Emergency-account exclusions are not verified. Passed only means no enabled sign-in-restricting all-users policy is without exclusions; it does not say the exclusions are the right ones.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.
2. Under **Users** > **Exclude**, add your emergency accounts, or a group that holds only those accounts.
3. If directory synchronization runs with an account, also exclude the role **Directory Synchronization Accounts**.

An excluded custom or deleted role leaves nobody out, so exclude users or a group.

Keep the exclusion as small as possible: everyone in it skips the policy. `MP.CA.Inv.Emergency-03` then checks that the emergency accounts are really left out.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%

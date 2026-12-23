Flags CA policies that use the 'approved client app' grant control. Since June 30, 2026, this control and the policies containing it are read-only: they can no longer be created or changed, but can still be disabled or deleted. Existing policies keep enforcing as long as they stay enabled, so the effect is a freeze, not a silent loss of enforcement. The migration step Microsoft describes is the combination 'approved client app' OR 'app protection policy', and after that just 'app protection policy'.

**How to read the result**
- **Passed:** no policy that is on or in report-only uses this control, or every one that does also accepts an app protection policy (OR), which is the migration step Microsoft asks for.
- **Failed:** a policy that is on or in report-only uses it without that alternative. It still works, but can no longer be edited.
- **Skipped:** The policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** disabled policies are not checked.

## How to fix

A policy that uses this control can no longer be edited, only turned off or deleted. So make a new one:

1. Check that the users have an app protection policy for iOS and Android (`MP.CA.Inv.Device-11`). Without it, the new policy blocks them.
2. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and create a policy with the same users, resources and conditions as the old one.
3. **Grant:** **Require app protection policy**.
4. Start with **Report-only**, look at the policy impact, then set the new policy to **On**.
5. Turn the old policy off, and delete it later.

See [Migrate approved client app to app protection policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app).

<!--- Results --->
%TestResult%

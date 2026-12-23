Checks that security defaults are off. Security defaults and Conditional Access cannot be used together: Microsoft requires turning security defaults off before you use Conditional Access policies. Security defaults are not bad in themselves. They are the right choice for a tenant without Conditional Access, but this pack looks at tenants that use Conditional Access.

**How to read the result**
- **Passed:** Security defaults `isEnabled` is false.
- **Skipped:** `isEnabled` is absent or not a boolean. Also when the policy cannot be read or does not return exactly one object.
- **Failed:** Security defaults `isEnabled` is true.

**Needs:** Graph `policies/identitySecurityDefaultsEnforcementPolicy` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That the tenant is protected. With security defaults off, only your own policies ask for MFA; `MP.CA.Inv.Foundation-09` checks that.

## How to fix

Turning security defaults off removes the MFA they ask for. Have the policies ready that take over, then do both steps right after each other.

1. Prepare at least these policies: MFA for all users, block legacy authentication, and MFA for administrators.
2. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Overview** > **Properties** and select **Manage security defaults**.
3. Set **Security defaults** to **Disabled**, choose the reason and save.
4. Set the policies to **On** straight away.

See [Security defaults in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults).

<!--- Results --->
%TestResult%

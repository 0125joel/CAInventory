# Foundation-03: Security defaults status

Checks that security defaults are off. Security defaults and Conditional Access cannot be used together: Microsoft requires turning security defaults off before you use Conditional Access policies. Security defaults are not bad in themselves. They are the right choice for a tenant without Conditional Access, but this pack looks at tenants that use Conditional Access.

**How to read the result**
- **Passed:** Security defaults `isEnabled` is false in a tenant with Entra ID P1.
- **Investigate:** `isEnabled` is absent or not a boolean, so the setting cannot be read. Also when the licenses cannot be read, so it is not known whether Conditional Access can replace security defaults. Also when the policy cannot be read or does not return exactly one object.
- **Skipped:** Security defaults are on and the tenant has no Entra ID P1, because Conditional Access is then not available and security defaults are what asks for MFA.
- **Failed:** Security defaults `isEnabled` is true in a tenant with Entra ID P1. Also when it is false and the tenant has no Entra ID P1: Microsoft says to enable security defaults when Conditional Access cannot be used, so the steps turn them on. The conclusion says only that security defaults are off and that the Conditional Access license is missing; per-user MFA can still apply, and `MP.CA.Inv.Foundation-04` reads it.

**Needs:** Graph `policies/identitySecurityDefaultsEnforcementPolicy` (Read-CAInvGraph), and `subscribedSkus` (permission `Organization.Read.All`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That the tenant is protected. With security defaults off, only your own policies ask for MFA; `MP.CA.Inv.Foundation-09` checks that.

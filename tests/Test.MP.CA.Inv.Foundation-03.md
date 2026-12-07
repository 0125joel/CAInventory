Checks whether security defaults are on. Security defaults and Conditional Access cannot be used together: Microsoft requires turning security defaults off before you rely on Conditional Access policies. That makes it the most binary blocker in the whole model, since there is no scenario where a CA go-live succeeds while the defaults are on. The defaults must therefore be off before you cut over; this counts as a hard precondition for the go-live gate.

**How to read the result**
- **Passed:** Security defaults `isEnabled` is false.
- **Investigate:** The policy cannot be read or does not return exactly one object. The test is skipped when `isEnabled` is absent or not a boolean.
- **Failed:** Security defaults `isEnabled` is true.

**Needs:** Graph `policies/identitySecurityDefaultsEnforcementPolicy` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That disabled is a universal recommendation; it is the CA migration criterion only.

<!--- Results --->
%TestResult%

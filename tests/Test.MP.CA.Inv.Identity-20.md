Cross-checks an enabled, tenant-wide CA policy that requires a compliant device against the guest population and the cross-tenant trust settings (Identity-14). If the policy requires a compliant device, there are guests in scope, the policy does not explicitly exclude guests, and no partner tenant is trusted for MFA or device compliance, then no guest will be able to sign in under this policy: their device can never be made compliant for this tenant. If trust does exist with at least one partner, it's not certain that covers all guests.

**Review question:** Can your guests still sign in once this policy applies?

**How to read the result**
- **Passed:** No enabled all-users policy that requires a compliant device (not as one alternative in an OR grant) lacks a guest-category exclusion.
- **Investigate:** Such a policy exists and partner or default inbound MFA/device trust exists.
- **Skipped:** No guests are returned. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** Such a policy exists and no partner or default MFA/device trust exists.

**Needs:** Graph `users`, `identity/conditionalAccess/policies`, `policies/crossTenantAccessPolicy/partners` and `default` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Partner trust does not establish device-trust coverage for every guest home tenant.

<!--- Results --->
%TestResult%

Cross-checks an enabled, tenant-wide CA policy that requires a compliant device against the guest population and the cross-tenant trust settings (Identity-14). If the policy requires a compliant device, there are guests in scope, the policy does not explicitly exclude guests, and no partner tenant is trusted for MFA or device compliance, then no guest will be able to sign in under this policy: their device can never be made compliant for this tenant. If trust does exist with at least one partner, it's not certain that covers all guests.

**Review question:** Can your guests still sign in once this policy applies?

**How to read the result**
- **Passed:** No enabled all-users policy that requires a compliant device (not as one alternative in an OR grant) lacks a guest-category exclusion.
- **Investigate:** Such a policy exists and a partner or the default inbound setting accepts compliant devices, which may not cover every guest's home tenant. Trust for MFA or hybrid joined devices does not count: it does not make a device compliant.
- **Skipped:** No guests are returned. Also when data cannot be read.
- **Failed:** Such a policy exists and no partner or default inbound setting accepts compliant devices.

**Needs:** Graph `users`, `identity/conditionalAccess/policies`, `policies/crossTenantAccessPolicy/partners` and `default` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Partner trust does not establish device-trust coverage for every guest home tenant.

<!--- Results --->
%TestResult%

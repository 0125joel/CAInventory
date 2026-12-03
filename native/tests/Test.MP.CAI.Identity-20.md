Cross-checks an enabled, tenant-wide CA policy that requires a compliant device against the guest population and the cross-tenant trust settings (Identity-14). If the policy requires a compliant device, there are guests in scope, the policy does not explicitly exclude guests, and no partner tenant is trusted for MFA or device compliance, then no guest will be able to sign in under this policy: their device can never be made compliant for this tenant. If trust does exist with at least one partner, it's not certain that covers all guests.

**Review question:** Can your guests still sign in once this policy applies?

<!--- Results --->
%TestResult%

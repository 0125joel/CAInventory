Checks whether the tenant trusts MFA or device compliance from an external partner tenant (cross-tenant inbound trust). Precheck: without guests in the tenant this does not apply, and this check is Skipped.

**Review question:** Do you trust the MFA and device claims from this partner tenant?

**How to read the result**
- **Passed:** No explicit cross-tenant partner organization accepts external MFA, compliant-device or hybrid-joined-device claims.
- **Investigate:** A partner accepts such claims (an organizational trust choice), or data cannot be read. Skipped when no guests are returned.

**Needs:** Graph `users` and `policies/crossTenantAccessPolicy/partners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Inherited default trust is not evaluated, nor complete guest coverage.

<!--- Results --->
%TestResult%

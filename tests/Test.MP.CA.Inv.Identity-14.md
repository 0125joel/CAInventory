Checks whether the tenant trusts MFA or device compliance from an external partner tenant (cross-tenant inbound trust). Precheck: without guests in the tenant this does not apply, and this check is Skipped.

**Review question:** Do you trust the MFA and device claims from this partner tenant?

**How to read the result**
- **Passed:** No explicit cross-tenant partner organization accepts external MFA, compliant-device or hybrid-joined-device claims.
- **Investigate:** A partner accepts such claims (an organizational trust choice).
- **Skipped:** No guests are returned. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `users` and `policies/crossTenantAccessPolicy/partners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Inherited default trust is not evaluated, nor complete guest coverage.

<!--- Results --->
%TestResult%

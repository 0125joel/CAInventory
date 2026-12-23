# Identity-14: Trust in MFA and devices of partner tenants reviewed

Checks whether the tenant trusts MFA or device compliance from a partner tenant (cross-tenant inbound trust). Without guests in the tenant this does not apply, and the check is Skipped.

**Review question:** Do you trust the MFA and device claims from this partner tenant?

**How to read the result**
- **Passed:** No explicit cross-tenant partner organization accepts external MFA, compliant-device or hybrid-joined-device claims, or you accepted every one that does.
- **Investigate:** A partner you did not accept accepts such claims (an organizational trust choice).
- **Skipped:** No guests are returned. Also when data cannot be read.

**Accepting:** to accept a partner organization (by its tenant id) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-14|<partner tenant id>=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted. The finding also says that the default setting for all other organizations is not part of this check.

**Needs:** Graph `users` and `policies/crossTenantAccessPolicy/partners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Inherited default trust is not evaluated, nor complete guest coverage.

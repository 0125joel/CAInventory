# Identity-14: Trust in MFA and devices of partner tenants reviewed

Checks whether the tenant trusts MFA or device compliance from a partner tenant (cross-tenant inbound trust). Without guests in the tenant this does not apply, and the check is Skipped.

**Review question:** Do you trust the MFA and device claims from this partner tenant?

**How to read the result**
- **Passed:** No partner organization has its own trust setting that accepts external MFA, compliant-device or hybrid-joined-device claims, or you accepted every one that does.
- **Investigate:** A partner you did not accept accepts such claims (an organizational trust choice).
- **Skipped:** There are no external users with an account: B2B collaboration guests or external members, for example from cross-tenant synchronization. Also when data cannot be read.

**Accepting:** to accept a partner organization (by its tenant id) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-14|<partner tenant id>=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted. The finding also says that the default setting is not part of this check. It applies to every other organization and to a partner without its own trust setting, which the table shows as Default setting (Microsoft Learn).

**Needs:** Graph `users` and `policies/crossTenantAccessPolicy/partners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Inherited default trust is not evaluated; `MP.CA.Inv.Identity-15` lists it. B2B direct connect users have no account in your tenant and are not counted. Complete guest coverage is not evaluated.

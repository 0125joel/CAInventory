# Identity-14: Trust in MFA and devices of partner tenants reviewed

Checks whether the tenant trusts MFA or device compliance from other organizations: the default setting, which applies to every organization without its own setting, and each partner with its own setting. Without guests in the tenant this does not apply, and the check is Skipped.

**Review question:** Do you trust the MFA and device claims from this partner tenant, and from every other organization through the default setting?

**How to read the result**
- **Passed:** The default setting trusts no MFA and no compliant or hybrid joined device claim, and no partner with its own setting accepts such a claim, or you accepted every one that does.
- **Failed:** The default setting trusts MFA from other organizations. That applies to every organization without its own setting, with or without partners, so the default is the first row of the table. A partner that only follows the default is not counted a second time. Zero Trust advises to accept the MFA claim only from organizations with a closer relationship and vetted MFA; that Failed on the default is our own elaboration of that advice, not a rule that Microsoft states.
- **Investigate:** The default setting trusts compliant or hybrid joined devices (there is no norm for that), or a partner with its own trust accepts such a claim and you did not accept it (an organizational trust choice).
- **Skipped:** There are no external users with an account: B2B collaboration guests or external members, for example from cross-tenant synchronization. Also when the default setting cannot be read or has no value, and no partner with its own trust waits for your decision (reason: Default setting not read). Also when data cannot be read.

**Accepting:** to accept a partner organization (by its tenant id) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-14|<partner tenant id>=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. An accepted partner does not clear a default that trusts MFA: that stays Failed. A partner without its own trust setting follows it, and the table shows such a partner as Yes (default) or No (default). `MP.CA.Inv.Identity-15` lists the default setting too.

**Repair when Failed:** first keep the trust for the partners you need (Organizational settings, Inbound access, Trust settings), then clear the MFA trust under Default settings. Guests of an organization without its own setting must then register for MFA in your tenant when a policy asks them for MFA.

**Needs:** Graph `users`, `policies/crossTenantAccessPolicy/partners` (Read-CAInvGraph) and `policies/crossTenantAccessPolicy/default` (v1.0), read whenever there are external users. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** B2B direct connect users have no account in your tenant and are not counted. Complete guest coverage is not evaluated. The result does not show whether a partner's own MFA is strong; it shows only the trust setting. Whether the inbound access settings let the users of an organization in at all is not read: a default that trusts MFA is Failed, also when the default blocks B2B collaboration.

# Foundation-04: Legacy per-user MFA

Measures for every enabled account, member or guest, whether legacy per-user MFA is still on (Enabled/Enforced) via the beta property perUserMfaState. Microsoft no longer recommends per-user MFA and advises moving to MFA enforced through Conditional Access, so this should be off before Conditional Access takes over MFA enforcement. The accounts still set to it are named in the finding. If it cannot be measured, the result is Review required and you can look in the portal.

**Review question:** Can the legacy per-user MFA policy be turned off?

**How to read the result**
- **Passed:** Every enabled account was assessed, except one that was deleted during the run, and none has per-user MFA `enabled` or `enforced`. Also Passed when no enabled account is left to check: there is none, or every enabled account was deleted during the run.
- **Investigate:** No users are returned, or the user list cannot be read, so legacy per-user MFA cannot be checked. Also when no enabled account has legacy per-user MFA, but some accounts could not be assessed. Also when an account has it and the licenses cannot be read, so it is not known whether Conditional Access can replace it.
- **Skipped:** An account has it and the tenant has no Entra ID P1: Microsoft keeps per-user MFA for a license without Conditional Access.
- **Failed:** At least one enabled account has per-user MFA `enabled` or `enforced`, in a tenant with Entra ID P1.

**Needs:** Graph `users`, and beta `users/{id}/authentication/requirements` per enabled account (Read-CAInvGraph). `subscribedSkus` when an account has per-user MFA (permission `Organization.Read.All`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Passed says only that no legacy per-user MFA was found in this tenant among the enabled accounts. For a guest from another tenant, [the home tenant decides](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/mfa/user-displayed-disabled-or-enabled-mfa), and this tenant shows disabled; that is not read.

Measures per user whether legacy per-user MFA is still on (Enabled/Enforced) via the beta property perUserMfaState. Microsoft no longer recommends per-user MFA and advises moving to MFA enforced through Conditional Access, so this should be off before Conditional Access takes over MFA enforcement. The accounts still set to it are named in the finding. If the measurement fails, the check becomes Not assessed with the portal as the fallback route.

**Review question:** Can the legacy per-user MFA policy be turned off?

**How to read the result**
- **Passed:** Every enabled member account was assessed and none has per-user MFA `enabled` or `enforced`.
- **Skipped:** No users or no enabled members are returned. Also when no enabled member has legacy per-user MFA, but some accounts could not be assessed. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** At least one enabled member has per-user MFA `enabled` or `enforced`.

**Needs:** Graph `users`, and beta `users/{id}/authentication/requirements` per enabled member (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Passed says only that no legacy per-user MFA was found among the enabled members.

<!--- Results --->
%TestResult%

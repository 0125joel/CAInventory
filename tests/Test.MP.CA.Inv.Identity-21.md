Checks whether an enabled CA policy requires MFA (or an authentication strength, or blocks) for guests and external users on all resources. Guests are covered when the policy includes All users, the Guest or external users keyword, or a guest-type selection that contains both B2B collaboration types (`b2bCollaborationGuest` and `b2bCollaborationMember`) for all tenants, and does not exclude either type. B2B direct connect, service provider and internal guest users are not required. An OR alternative (such as a compliant device) that bypasses MFA does not count. Emergency-account exclusions are expected and ignored.

**Review question:** Does every guest have to do MFA before reaching your resources?

**How to read the result**
- **Passed:** At least one enabled policy requires MFA, an authentication strength or a block for those guest types on all resources, with no app, location, platform, device-filter or risk condition that narrows it.
- **Failed:** No enabled policy covers all guests on all resources with MFA or a block. The summary says when policies cover only part of the guests or sign-ins (some guest types or specific tenants, an excluded app, a narrowing condition). Report-only and disabled policies do not count.
- **Investigate:** The policies cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Group-based include or exclude lists are not expanded. Whether a guest can actually satisfy the control is not tested: authentication strength applies only to guests from Microsoft Entra ID, and the MFA claim of the home tenant is only accepted when cross-tenant MFA trust is on (see Identity-14); otherwise guests register MFA again in your tenant.

<!--- Results --->
%TestResult%

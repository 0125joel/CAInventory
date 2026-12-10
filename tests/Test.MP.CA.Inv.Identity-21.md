Checks whether B2B collaboration guest users and other external users have to do MFA. Both types are covered when an enabled policy requires the 'Require multifactor authentication' grant control (or blocks) on all resources, for all tenants, at every sign-in-risk level. Coverage is added up per type across all policies that are on, so one policy for both types or two policies that together cover them both pass. Emergency-account exclusions are expected and ignored.

Only the 'Require multifactor authentication' grant control or a block counts here. An authentication strength alone does not count. Microsoft Learn says an authentication strength only applies to external users who sign in with Microsoft Entra ID. Guests who use an email one-time passcode, SAML/WS-Fed, Google federation or a Microsoft personal (MSA) account are not reached by it, and for them Microsoft names the MFA grant control.

The other four types (B2B collaboration member users, B2B direct connect users, local guest users and service provider users) are checked in Identity-23.

**Review question:** Does every B2B collaboration guest and other external user have to do MFA before reaching your resources?

**How to read the result**
- **Passed:** For both types, at least one enabled policy requires MFA (or blocks), on all resources, for all tenants, without excluding the type and without a risk, platform, location, device, client app or authentication flow condition that narrows it. A policy that only blocks device code flow or authentication transfer does not count. Selecting every sign-in-risk level does not narrow it.
- **Failed:** At least one of the two types is not fully covered. The table shows per type which policy covers it, or what is missing: only specific tenants, some tenants excluded, not all resources, a narrowing condition, or only an authentication strength. Report-only and disabled policies do not count.
- **Investigate:** The policies cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Group-based include or exclude lists are not expanded. Whether a guest can actually satisfy the control is not tested: the home tenant's MFA claim is only accepted when cross-tenant MFA trust is on (see Identity-14). The other four external user types are not looked at here; see Identity-23.

<!--- Results --->
%TestResult%

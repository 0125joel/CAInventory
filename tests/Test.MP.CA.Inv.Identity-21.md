Checks whether every guest and external user has to do MFA, as in Microsoft's Zero Trust policy "Require MFA always for guests and external users". That policy includes all six guest and external user types on all resources and requires MFA at every sign-in-risk level. Coverage is added up per type across all policies that are on, so one policy for all types or several policies that together cover them both pass. Emergency-account exclusions are expected and ignored.

A guest type and the account a guest signs in with are two different things. B2B collaboration guests and members can have an Entra account, but also a Microsoft account, Google, SAML/WS-Fed or an email one-time passcode. An authentication strength only applies to external users who sign in with Entra ID; for the others Microsoft names the 'Require MFA' grant control. So for the B2B collaboration types and other external users, only 'Require MFA' or a block counts. For direct connect, service provider and local guest users, who always sign in with Entra ID, an authentication strength counts too.

**Review question:** Does every guest have to do MFA before reaching your resources?

**How to read the result**
- **Passed:** For each of the six types, at least one enabled policy requires MFA (or blocks), on all resources, for all tenants, without excluding the type and without a risk, platform, location, device, client app or authentication flow condition that narrows it. A policy that only blocks device code flow or authentication transfer does not count. Selecting every sign-in-risk level, as the Zero Trust policy does, does not narrow it.
- **Failed:** At least one type is not fully covered. The table shows per type which policy covers it, or what is missing: only specific tenants, some tenants excluded, not all resources, a narrowing condition, or an authentication strength that does not reach guests without an Entra account. Report-only and disabled policies do not count.
- **Investigate:** The policies cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Group-based include or exclude lists are not expanded. A type that cannot occur in your tenant (for example B2B direct connect when inbound direct connect is blocked) still counts as a gap, as in the Zero Trust policy. Whether a guest can actually satisfy the control is not tested: the home tenant's MFA claim is only accepted when cross-tenant MFA trust is on (see Identity-14), and B2B direct connect users are blocked by an MFA requirement without that trust. When a policy with an authentication strength also reaches guests without an Entra account, Microsoft does not document whether it is skipped for them or blocks them: test that with such a guest.

<!--- Results --->
%TestResult%

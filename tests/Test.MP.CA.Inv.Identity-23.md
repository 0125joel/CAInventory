Checks whether the external users who normally have an Entra account have to do MFA with an authentication strength that does not allow SMS or voice. This covers four types: B2B collaboration member users, B2B direct connect users, local guest users and service provider users. A type is covered when an enabled policy requires such a strength (or blocks) on all resources, for all tenants, at every sign-in-risk level. Coverage is added up per type across all policies that are on. Emergency-account exclusions are expected and ignored.

A strength counts only when none of its allowed combinations contain the 'sms' or 'voice' mode. Plain 'Require multifactor authentication' does not count here, and neither does the built-in 'Multifactor authentication' strength, because both still accept SMS and voice. Microsoft names SMS and phone calls as weak MFA methods for external user accounts (SIM swapping, phishing). Microsoft-provided SMS and voice also retire for external users on 1 July 2027, and for local guest users on 1 February 2027.

This is stricter than Microsoft's own guidance. For guests, Microsoft recommends the built-in 'Multifactor authentication' strength. This check asks for more, so a tenant that follows that advice fails here by design. Identity-21 checks the MFA grant control for the other two types.

Some users cannot meet the requirement without inbound MFA trust in your cross-tenant access settings. B2B direct connect users always do MFA in their home tenant, so they need that trust. B2B collaboration members need it when the strength has no combination made only of password, SMS, voice, Authenticator push and software OATH, the methods external users can use in your tenant. When such a policy covers them and default inbound MFA trust is off, the table shows a note. These users are then blocked rather than let in, so the note never fails the check.

**Review question:** Do external users with an Entra account have to do MFA with a method stronger than SMS or voice?

**How to read the result**
- **Passed:** For each of the four types, at least one enabled policy requires an authentication strength without SMS or voice (or blocks), on all resources, for all tenants, without excluding the type and without a risk, platform, location, device, client app or authentication flow condition that narrows it. Selecting every sign-in-risk level does not narrow it.
- **Failed:** At least one type is not fully covered. The table shows per type which policy covers it, or what is missing: only specific tenants, some tenants excluded, not all resources, a narrowing condition, plain Require MFA, or a strength that still allows SMS or voice. Report-only and disabled policies do not count.
- **Investigate:** The policies or authentication strengths cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` and `identity/conditionalAccess/authenticationStrength/policies` (Read-CAInvGraph). Only when a home-tenant-only strength is found: `policies/crossTenantAccessPolicy/default` and `policies/crossTenantAccessPolicy/partners`. Permission `Policy.Read.All`. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** B2B collaboration members are usually Entra accounts (cross-tenant sync, multitenant organization), but Microsoft does not guarantee it. A member invited with Gmail or an email one-time passcode is not reached by an authentication strength. SMS and voice in the resource tenant are governed by the authentication methods policy, which is not checked here. Whether service provider (GDAP) users can meet the strength is not tested. A Temporary Access Pass is in neither column of Microsoft's external-user method table, so whether it works for external users is not tested. A strength that accepts federated MFA from an external identity provider counts, although that provider may itself use SMS. Group-based include or exclude lists are not expanded.

<!--- Results --->
%TestResult%

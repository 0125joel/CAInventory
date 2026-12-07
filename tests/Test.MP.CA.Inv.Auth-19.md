Checks that every directory role Microsoft recommends for phishing-resistant MFA (the 14 roles in config/admin-roles.json) is targeted by an enabled Conditional Access policy that requires a phishing-resistant authentication strength for all resources. The built-in Phishing-resistant MFA strength counts, and so does a custom strength whose allowed combinations use only FIDO2, Windows Hello for Business or certificate-based multifactor methods. A policy that offers another control as an alternative (OR with a compliant device, for example) does not count. Emergency access accounts are expected to be excluded and do not fail the check. Without this policy, a phished or replayed password and MFA code is enough to take over an administrator account.

**How to read the result**
- **Passed:** Every listed role is included, directly or through All users, by at least one enabled policy that requires a phishing-resistant authentication strength and targets All resources without excluding an application.
- **Failed:** One or more roles are not covered; the result lists their names in a table. Report-only and disabled policies do not count.
- **Investigate:** The Conditional Access policies, the authentication strengths or the role list could not be read.

**Needs:** Graph `identity/conditionalAccess/policies` and `identity/conditionalAccess/authenticationStrength/policies` (Read-CAInvGraph, permission `Policy.Read.All`); the admin-roles and method-strength-map config lists. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Users and groups excluded from a policy are not computed, so an administrator who sits in an exclusion is still counted as covered. Other conditions (platform, location, device filter, risk, client app) are not evaluated. A role is covered per role, not per assignment: roles outside the list, custom roles and administrative-unit scoped roles are not assessed, and Conditional Access does not enforce them either. That administrators have registered a phishing-resistant method is assessed by `Auth-12`.

<!--- Results --->
%TestResult%

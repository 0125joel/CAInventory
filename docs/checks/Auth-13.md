# Auth-13: Every user meets the method minimum

Checks for each user whether the strongest registered method meets a minimum (config/method-strength-map.json). By default the minimum is Microsoft's built-in Multifactor authentication strength. Registered external MFA also meets this default, because it counts as MFA. External MFA satisfies no [authentication strength](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-external-method-provider), also not the built-in MFA strength; only the grant Require multifactor authentication accepts it. A user below it has no method that counts toward MFA, and is stopped as soon as a policy requires MFA.

You can ask for more by setting `defaultMinimumWeight` to a number. The order is then SMS and voice, Temporary Access Pass, one-time code, push, phishing-resistant. That order is a choice of this pack, not a classification by Microsoft.

A registered method counts only when the methods policy allows it: someone who has a method for MFA and is not MFA capable in the report has none that is allowed. Windows Hello for Business and Platform Credential are not in that policy, so this says nothing about them. A certificate follows the certificate settings of the tenant.

A method the pack does not know never makes a user fail. With the default minimum, the user is fine when Graph says that the user is registered for MFA. Otherwise the user is reported as not recognized.

**How to read the result**
- **Passed:** Every registration row meets the configured method minimum.
- **Failed:** One or more users are below the configured method minimum, or have registered only methods that are not allowed. The table lists each user with their registered methods. The raw data holds them too.
- **Investigate:** A user has only methods that the strength map does not recognize, a certificate whose rules decide, or a method that is not allowed while the migration to the methods policy is not complete (`MP.CA.Inv.Auth-02`), and nobody is proven to be below the minimum. The table says which.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data could not be read (or the strength map has no methods).

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, `users`; the `method-strength-map` config file; optional setting `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. The user account of an agent (`agentUser`) is left out, because it cannot register a method; `Auth-12` names one that holds a directory role.

**Not proven:** Report latency applies, and the method minimum is the one in config/method-strength-map.json. The report leaves out external MFA (Microsoft Learn). The check reads it per user only for users who would otherwise be below the minimum, and only when an external method is on in the methods policy; a registered one counts as MFA, unless you set a weight minimum, which gives Investigate. A user who can use external MFA through a group enabled for it, without registering it, is not seen. With a minimum of your own, a stronger method that is not allowed still counts when the user can do MFA with another one.

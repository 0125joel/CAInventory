# Auth-13: Every user meets the method minimum

Checks for each user whether the strongest registered method meets a minimum (config/method-strength-map.json). By default the minimum is Microsoft's built-in Multifactor authentication strength. A user below it has no method that counts toward MFA, and is stopped as soon as a policy requires MFA.

You can ask for more by setting `defaultMinimumWeight` to a number. The order is then SMS and voice, Temporary Access Pass, one-time code, push, phishing-resistant. That order is a choice of this pack, not a classification by Microsoft.

A method the pack does not know never makes a user fail. With the default minimum, the user is fine when Graph says that the user is registered for MFA. Otherwise the user is reported as not recognized.

**How to read the result**
- **Passed:** Every registration row meets the configured method minimum.
- **Failed:** One or more users are below the configured method minimum. The table lists each user with their registered methods. The raw data holds them too.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data could not be read (or the strength map has no methods). Also when users have only methods that the strength map does not recognize, and nobody is proven to be below the minimum.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, `users`; the `method-strength-map` config file; optional setting `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. The user account of an agent (`agentUser`) is left out, because it cannot register a method; `Auth-12` names one that holds a directory role.

**Not proven:** Report latency applies, and the method minimum is the one in config/method-strength-map.json.

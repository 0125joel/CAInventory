Checks per user the strongest registered method against a floor (config/method-strength-map.json). By default that floor is Microsoft's built-in Multifactor authentication strength: below the minimum then means none of the registered methods counts toward MFA, i.e. this user cannot do MFA at all once enforcement kicks in. Set defaultMinimumWeight to a number to enforce a stricter weight threshold instead (SMS/voice < TAP < OTP < push < phishing-resistant); that relative ordering is this module's own judgment call, not a Microsoft classification, since Microsoft itself treats those three as equivalent. A Gap record per user below the minimum, plus an aggregate. With the default floor, an unknown method type never drops a user below the minimum as long as Graph itself reports isMfaRegistered; such users are listed separately as Investigate. With a numeric defaultMinimumWeight, a user below the weight who has any unknown method is also Investigate rather than Failed.

**How to read the result**
- **Passed:** Every registration row meets the configured method minimum.
- **Failed:** One or more users are below the configured method minimum. The result lists each user with their registered methods.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data could not be read (or the strength map has no methods). Also when users have only methods that the strength map does not recognize, and nobody is proven to be below the minimum.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, `users`; the `method-strength-map` config file; optional setting `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. The user account of an agent (`agentUser`) is left out, because it cannot register a method; `Auth-12` names one that holds a directory role.

**Not proven:** Report latency applies, and the method minimum is the one in config/method-strength-map.json.

<!--- Results --->
%TestResult%

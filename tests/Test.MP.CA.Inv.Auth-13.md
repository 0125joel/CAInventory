Checks per user the strongest registered method against a floor (config/method-strength-map.json). By default that floor is Microsoft's built-in Multifactor authentication strength: below the minimum then means none of the registered methods counts toward MFA, i.e. this user cannot do MFA at all once enforcement kicks in. Set defaultMinimumWeight to a number to enforce a stricter weight threshold instead (SMS/voice < TAP < OTP < push < phishing-resistant); that relative ordering is this module's own judgment call, not a Microsoft classification, since Microsoft itself treats those three as equivalent. A Gap record per user below the minimum, plus an aggregate. With the default floor, an unknown method type never drops a user below the minimum as long as Graph itself reports isMfaRegistered; such users are listed separately as Investigate. With a numeric defaultMinimumWeight, a user below the weight who has any unknown method is also Investigate rather than Failed.

**How to read the result**
- **Passed:** Every registration row meets the configured method minimum.
- **Investigate:** No user is below the minimum, but some have unrecognized or unresolved methods.
- **Failed:** One or more users are below the configured method minimum. The result lists each user with their registered methods.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups; the `method-strength-map` config file; optional setting `CAInventory.TenantId`.

**Not proven:** Report latency applies, and the method minimum is the one in config/method-strength-map.json.

<!--- Results --->
%TestResult%

# Auth-08: Registration campaign status and configuration

Records whether the registration campaign (the prompt to register a method) is on, who it targets and whether registration is required after the snoozes. It shows who gets the prompt.

**What counts**
- When the campaign is on and `enforceRegistrationAfterAllowedSnoozes` is false, users can snooze without a limit (Microsoft Learn).
- The state `default` means Microsoft managed. Microsoft sets the method and the snoozes; you can still include or exclude users and groups.
- A Microsoft managed campaign is Skipped. When it targets passkeys, people can snooze without a limit.

**How to read the result**
- **Passed:** The campaign is off, or on with required registration after the allowed snoozes. The table shows state, targets, exclusions and whether registration is required.
- **Failed:** The campaign is `enabled` and `enforceRegistrationAfterAllowedSnoozes` is false.
- **Skipped:** The campaign is managed by Microsoft, or the setting was not returned. Also when the campaign could not be read, or has an unknown state or target.

**Needs:** Graph `policies/authenticationMethodsPolicy`, permission `Policy.Read.All`. Optional setting `CAInventory.TenantId`.

**Not proven:** The check records configuration, not complete user coverage.

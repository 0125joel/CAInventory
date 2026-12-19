Records whether the registration campaign (proof-up nudge) is on, which method is targeted, and how the include/exclude targeting looks. Baseline context for who gets hit by a registration nudge unprompted. Gap when the state is enabled and enforceRegistrationAfterAllowedSnoozes is false, because users can then snooze indefinitely (Learn). State 'default' means Microsoft managed: Microsoft sets the method and the snooze settings; you can still include or exclude users and groups. This is Skipped, because Microsoft manages it; when the campaign targets passkeys, people can snooze without a limit.

**How to read the result**
- **Passed:** The campaign is off, or on with required registration after the allowed snoozes. The result shows its state, targets and whether registration is required after the snoozes.
- **Skipped:** The campaign is managed by Microsoft (Microsoft sets the method and the snoozes; Microsoft Learn: when it targets passkeys, people can snooze without a limit), or the setting enforceRegistrationAfterAllowedSnoozes was not returned. Also when the campaign could not be read, or has an unrecognized state or targeting.
- **Failed:** The campaign is `enabled` and `enforceRegistrationAfterAllowedSnoozes` is false.

**Needs:** Graph `policies/authenticationMethodsPolicy`; optional setting `CAInventory.TenantId`.

**Not proven:** It records configuration, not complete user coverage.

<!--- Results --->
%TestResult%

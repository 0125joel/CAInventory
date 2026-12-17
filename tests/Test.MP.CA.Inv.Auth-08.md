Records whether the registration campaign (proof-up nudge) is on, which method is targeted, and how the include/exclude targeting looks. Baseline context for who gets hit by a registration nudge unprompted. Gap when the state is enabled and enforceRegistrationAfterAllowedSnoozes is false, because users can then snooze indefinitely (Learn). State 'default' means Microsoft managed: Microsoft sets method and snooze settings and the targeting is not exposed, so this is Review required and all users are assumed in scope.

**How to read the result**
- **Passed:** The campaign is off, managed by Microsoft, or on with required registration after the allowed snoozes. Microsoft Learn: use Microsoft managed to apply the recommended settings. The result shows its state, targets and whether registration is required after the snoozes.
- **Skipped:** The campaign could not be read, or has an unrecognized state or targeting.
- **Failed:** The campaign is `enabled` and `enforceRegistrationAfterAllowedSnoozes` is false.

**Needs:** Graph `policies/authenticationMethodsPolicy`; optional setting `CAInventory.TenantId`.

**Not proven:** It records configuration, not complete user coverage.

<!--- Results --->
%TestResult%

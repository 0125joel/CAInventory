# Auth-08: Registration campaign status and configuration

Records whether the registration campaign (the prompt to register a method) is on, who it targets and whether registration is required after the snoozes. It shows who gets the prompt.

**What counts**
- When an Authenticator campaign is `enabled` and `enforceRegistrationAfterAllowedSnoozes` is false, users can snooze without a limit (Microsoft Learn). The check fails that.
- The state `default` means Microsoft managed. Microsoft sets the method and the snoozes; you can still include or exclude users and groups. A Microsoft managed campaign is not judged.
- The state `enabled` means you choose the method and the snoozes yourself. Unlimited snoozes for passkeys are then your choice, not Microsoft's, and they are not judged here (Learn: "Choose a campaign state", Limited number of snoozes: Enabled "On or off").
- There is nothing to judge when the campaign is off, has no target, is Microsoft managed, or is `enabled` for passkeys with unlimited snoozes. A rollout wave does not wait for it.

**How to read the result**
- **Passed:** The campaign is `enabled` with a limited number of snoozes, so registration is required after the allowed snoozes. The table shows state, targets, exclusions and whether registration is required.
- **Failed:** The campaign is `enabled`, targets Microsoft Authenticator and `enforceRegistrationAfterAllowedSnoozes` is false.
- **Investigate:** The campaign is `enabled` with unlimited snoozes and Graph does not say which method it targets, or it targets only a deleted or unknown group. A group that could not be read may exist: with unlimited snoozes for Microsoft Authenticator the result is then Failed.
- **Skipped, Nothing to judge:** The campaign is off, managed by Microsoft, has no target, or is `enabled` for passkeys with unlimited snoozes. In the rollout wave this shows as Nothing to judge.
- **Skipped:** The setting was not returned. Also when the campaign could not be read, or has an unknown state or target.

**Needs:** Graph `policies/authenticationMethodsPolicy`, permission `Policy.Read.All`; `groups` (`Group.Read.All`) only to tell a deleted target group from one that could not be read. Optional setting `CAInventory.TenantId`.

**Not proven:** The check records configuration, not complete user coverage. The unlimited snoozes of a passkey campaign are not judged: in the Microsoft managed state Microsoft sets them, and in the Enabled state they are the administrator's choice.

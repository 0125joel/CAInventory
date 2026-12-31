# Auth-08: Registration campaign status and configuration

Records whether the registration campaign (the prompt to register a method) is on, who it targets and whether registration is required after the snoozes. It shows who gets the prompt.

**What counts**
- When an Authenticator campaign is `enabled` and `enforceRegistrationAfterAllowedSnoozes` is false, users can snooze without a limit (Microsoft Learn). The summary says so.
- The state `default` means Microsoft managed. Microsoft sets the method and the snoozes; you can still include or exclude users and groups. A Microsoft managed campaign is not judged.
- The state `enabled` means you choose the method and the snoozes yourself. Unlimited snoozes for passkeys are then your choice, not Microsoft's, and they are not judged here (Learn: "Choose a campaign state", Limited number of snoozes: Enabled "On or off").
- The check only lists the campaign (Inventory, not a control), in every state. A rollout wave does not wait for it.

**How to read the result**
- **Skipped (Inventory, not a control):** The table shows the state, the targets, the exclusions, whether registration is required after the snoozes, and the method and the snooze days when Graph returns them. The summary says what state the campaign is in: on with or without a limit on snoozes, on without a target, on for only deleted or unknown groups, off, or managed by Microsoft.
- **Investigate:** The campaign could not be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`, permission `Policy.Read.All`; `groups` (`Group.Read.All`) only to tell a deleted target group from one that could not be read. Optional setting `CAInventory.TenantId`.

**Not proven:** The check records configuration, not complete user coverage. The unlimited snoozes of a passkey campaign are not judged: in the Microsoft managed state Microsoft sets them, and in the Enabled state they are the administrator's choice.

# Auth-15: Self-service password reset

Graph shows only a part of self-service password reset. The registration report says per user whether it is on (`isSsprEnabled`). The number of methods, the notifications and password writeback are not in it, so this check asks a person to confirm the whole. SSPR and MFA registration share methods; a combined registration avoids double nudges.

**Review question:** Is self-service password reset set up as intended?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Auth-15=yyyy-MM-dd` with a date in the last 365 days. The pack records the review; it does not verify the content.
- **Investigate:** No valid confirmation is recorded, so a manual check is needed. The table lists what to confirm.

`MP.CA.Inv.Auth-20` checks the separate setting for administrators.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails` for `isSsprEnabled`, permission `AuditLog.Read.All`, already in the pack. No ARM or Log Analytics read. Optional Maester setting `CAInventory.ManualConfirmations`.

**Not proven:** The check reads only `isSsprEnabled` per user, so it shows who may reset their password, not the methods, notifications or writeback. For the rest, look at **Authentication methods** > **User registration details** in the Entra admin center.

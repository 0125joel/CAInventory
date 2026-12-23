# Auth-15: Self-service password reset

SSPR is only partly readable via Graph: the enablement status, target audience, and password writeback remain largely portal-dependent. This check flags that a human needs to confirm this. SSPR and MFA registration share methods; a combined registration avoids double nudges.

**Review question:** Is self-service password reset set up as intended?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Auth-15=yyyy-MM-dd` with a date in the last 365 days. The pack records the review; it does not verify the content.
- **Investigate:** No valid confirmation is recorded, so a manual check is needed. The table lists what to confirm.

`MP.CA.Inv.Auth-20` checks the separate setting for administrators.

**Needs:** No Graph, ARM or Log Analytics read. Optional Maester setting `CAInventory.ManualConfirmations`.

**Not proven:** Graph does not establish enablement, targeting and password writeback.

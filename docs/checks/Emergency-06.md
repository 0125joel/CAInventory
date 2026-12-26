# Emergency-06: Break-glass procedure (manual)

Credential storage, use of a privileged access workstation, physical access and the emergency procedure cannot be read from the tenant, and this pack does not read whether an alert fires on a sign-in. A person has to check them.

Microsoft recommends that the Global Administrator role of emergency accounts is permanently active, not eligible through PIM, because an activation itself needs working verification. Test at least every ninety days.

**Review question:** Has the emergency procedure been tested and documented?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Emergency-06=yyyy-MM-dd` with a date in the last 90 days, because Microsoft asks for a test at least every 90 days. The pack records the review; it does not verify the content.
- **Investigate:** no valid confirmation is recorded. Manual evidence is required for credential vaulting, four-eyes access, privileged workstation use, physical access, the alert and the emergency runbook.

The table lists what to confirm: credential vault and four-eyes access, privileged workstation, physical access, the runbook and its test, an alert on every sign-in by an emergency account (Microsoft Learn), a permanent (not PIM-eligible) Global Administrator assignment, and a test at least every 90 days. The configured accounts are listed below it.

**Needs:** Graph (`users/{id}`), only as context for the configured accounts. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId` and `CAInventory.ManualConfirmations`. A failed read does not change the result.

**Not proven:** Graph cannot approve these procedures; the configured accounts are context only.

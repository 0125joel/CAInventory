Credential storage, PAW use, physical access, and the emergency procedure cannot be read from the tenant. This check flags that a human needs to validate this: vault, four-eyes, test report. Factor into that validation that Microsoft recommends the Global Administrator role for emergency accounts be permanently active and not eligible via PIM, since an activation itself requires working verification, and that there should be a validation round at least every ninety days.

**Review question:** Has the emergency procedure been tested and documented?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Emergency-06=yyyy-MM-dd` with a date in the last 90 days, because Microsoft asks for a test at least every 90 days. The pack records the review; it does not verify the content.
- **Investigate:** no valid confirmation is recorded. Manual evidence is required for credential vaulting, four-eyes access, privileged workstation use, physical access and the emergency runbook.

The result lists what to confirm: credential vault and four-eyes access, privileged workstation, physical access, the runbook and its test, a permanent (not PIM-eligible) Global Administrator assignment, and a test at least every 90 days.

**Needs:** Graph (`users/{id}`), only as context for the configured accounts. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId` and `CAInventory.ManualConfirmations`. A failed read does not change the result.

**Not proven:** Graph cannot approve these procedures; the configured accounts are context only.

<!--- Results --->
%TestResult%

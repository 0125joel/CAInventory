Credential storage, PAW use, physical access, and the emergency procedure cannot be read from the tenant. This check flags that a human needs to validate this: vault, four-eyes, test report. Factor into that validation that Microsoft recommends the Global Administrator role for emergency accounts be permanently active and not eligible via PIM, since an activation itself requires working verification, and that there should be a validation round at least every ninety days.

**Review question:** Has the emergency procedure been tested and documented?

**How to read the result**
- **Passed:** not returned; the test always returns Investigate.
- **Investigate:** always. Manual evidence is required for credential vaulting, four-eyes access, privileged workstation use, physical access and the emergency runbook.

**Needs:** Graph (`users/{id}`), only as context for the configured accounts. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`. A failed read does not change the result.

**Not proven:** Graph cannot approve these procedures; the configured accounts are context only.

<!--- Results --->
%TestResult%

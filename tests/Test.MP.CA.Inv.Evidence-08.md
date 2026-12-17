Counts the risk detections within the window (Identity Protection, P2). Context for how often risk-based CA would actually have fired in practice.

**How to read the result**
- **Passed:** At least one risk detection was found, or no detections were found in the audit window (measured, not complete).
- **Skipped:** Entra ID P2 is not detected. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskDetections`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the detections are inventoried only; this is not a security verdict or retention guarantee.

<!--- Results --->
%TestResult%

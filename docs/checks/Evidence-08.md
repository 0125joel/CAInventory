# Evidence-08: Risk detections

Counts the risk detections within the window (Identity Protection, P2). Context for how often risk-based CA would actually have fired in practice.

**How to read the result**
- **Skipped (Inventory, not a control):** At least one risk detection was found, or no detections were found in the audit window (measured, not complete).
- **Investigate:** The lookback setting is outside 1 to 90 or a Graph read fails.
- **Skipped:** Entra ID P2 is not detected.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskDetections`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the detections are inventoried only; this is not a security verdict or retention guarantee.

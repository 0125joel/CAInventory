# Condition-09: No sign-ins with legacy authentication

Counts observed sign-ins with a legacy client (IMAP, POP, SMTP, MAPI, ActiveSync, Other clients, and other listed Exchange protocols such as Autodiscover and Exchange Web Services) within the log window, based on an explicit list of clientApp names. An unknown or unrecognized clientApp doesn't count as legacy. Legacy protocols cannot do MFA, so an MFA policy stops them only where it applies to all client apps. Without logs that were returned the result is Skipped, and a log that cannot be read is Investigate. It is never Passed: seeing nothing is not proof that nothing is used.

**Review question:** Is this legacy traffic known, and can it be turned off?

**How to read the result**
- **Passed:** No successful sign-ins used known legacy clients in the observed interactive sign-ins (`CAInventory.LookbackDays`) or non-interactive sign-ins (`CAInventory.ImpactLookbackDays`). Failed attempts with a legacy client give no access; the finding names their number.
- **Failed:** At least one successful interactive or non-interactive sign-in used a known legacy client (unknown client types are excluded).
- **Investigate:** Data cannot be read.
- **Investigate:** No interactive sign-ins were returned and the non-interactive log shows no legacy use either. Also when no legacy use was seen in the interactive sign-ins, but the non-interactive sign-ins could not be read or that log returned no sign-ins at all.

From the non-interactive log only the sign-ins with a legacy client are read, from Graph, so the read stays short in a large tenant. A workspace is not needed.

Days that no source proves to hold are named under **Not assessed**; they do not change the result. See [Sign-ins older than 30 days](../configuration.md#sign-ins-older-than-30-days).

**Needs:** Graph `auditLogs/signIns` for the interactive sign-ins of the last 30 days; for older ones, up to `CAInventory.LookbackDays` (default 90, 1 to 90), a workspace or Microsoft Defender, both optional; non-interactive sign-ins with a legacy client from the same endpoint, filtered by `CAInventory.ImpactLookbackDays` (default 14, 1 to 30); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** not observing legacy sign-ins is not proof of non-use or complete retention: a Passed result only covers the sign-ins that were returned, and not the days under **Not assessed**. The non-interactive window is shorter than the interactive one, so older non-interactive use is not covered. Unknown client types are not counted as legacy.

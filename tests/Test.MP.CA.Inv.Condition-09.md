Counts observed sign-ins with a legacy client (IMAP, POP, SMTP, MAPI, ActiveSync, Other clients, and other listed Exchange protocols such as Autodiscover and Exchange Web Services) within the log window, based on an explicit list of clientApp names. An unknown or unrecognized clientApp doesn't count as legacy. Legacy protocols cannot do MFA, so MFA-based Conditional Access controls cannot protect them. Without logs the result is Skipped, never Passed: seeing nothing is not proof that nothing is used.

**Review question:** Is this legacy traffic known, and can it be turned off?

**How to read the result**
- **Passed:** No successful sign-ins used known legacy clients in the observed interactive sign-ins (`CAInventory.LookbackDays`) or non-interactive sign-ins (`CAInventory.ImpactLookbackDays`).
- **Failed:** At least one successful interactive or non-interactive sign-in used a known legacy client (unknown client types are excluded).
- **Skipped:** No interactive sign-in data was returned; legacy usage cannot be assessed. Also when data cannot be read. Also when no legacy use was seen in the interactive sign-ins, but the non-interactive sign-ins could not be read or that log returned no sign-ins at all.

From the non-interactive log only the sign-ins with a legacy client are read, from Graph, so the read stays short in a large tenant. A workspace is not needed.

**Needs:** Graph `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90) for interactive sign-ins; non-interactive sign-ins with a legacy client from the same endpoint, filtered by `CAInventory.ImpactLookbackDays` (default 14, 1 to 30); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** not observing legacy sign-ins is not proof of non-use or complete retention: a Passed result only covers the sign-ins that were returned. The non-interactive window is shorter than the interactive one, so older non-interactive use is not covered. Unknown client types are not counted as legacy.

## How to fix

1. Look in `MP.CA.Inv.Condition-11` which users, apps and devices still use a legacy client.
2. Solve each source:
   - **An old Outlook or mail app:** use a version with modern authentication, or Outlook for mobile or the web.
   - **A printer, scanner or application that sends mail:** use a method that supports OAuth, or a mail relay.
   - **An unknown user or place:** treat it as a possible attack. Reset the password and look at the sign-ins.
3. Then block legacy authentication (`MP.CA.Inv.Condition-10`).

Sign-ins from before the change stay in the log. The result becomes Passed when they fall outside the window.

See [Block legacy authentication](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication).

<!--- Results --->
%TestResult%

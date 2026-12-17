Counts observed sign-ins with a legacy client (IMAP, POP, SMTP, MAPI, ActiveSync, Other clients, and other listed Exchange protocols such as Autodiscover and Exchange Web Services) within the log window, based on an explicit list of clientApp names. An unknown or unrecognized clientApp doesn't count as legacy but is reported separately. Legacy protocols cannot do MFA, so MFA-based Conditional Access controls cannot protect them. Without logs this is Not assessed and never Ready: an empty observation is not proof of non-use.

**Review question:** Is this legacy traffic known, and can it be turned off?

**How to read the result**
- **Passed:** No successful sign-ins used known legacy clients in the observed log entries.
- **Failed:** At least one successful sign-in used a known legacy client (unknown client types are excluded).
- **Skipped:** No sign-in data was returned; legacy usage cannot be assessed. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `auditLogs/signIns` filtered by `CAInventory.LookbackDays` (default 90, 1 to 90); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** not observing legacy sign-ins is not proof of non-use or complete retention: a Passed result only covers the sign-ins that were returned. Unknown client types are not counted as legacy.

<!--- Results --->
%TestResult%

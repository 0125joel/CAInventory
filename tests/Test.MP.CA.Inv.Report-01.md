Adds two pages to the Maester report: **Rollout waves** (per wave and per policy type: the conditions, their status and whether the wave may open) and **Registration & methods** (every member user with registered methods, method minimum and last successful sign-in, plus the method matrix with observed usage). This row is a report, not a control: it does not count toward the pass rate.

**Review question:** Which wave can open now, and which users or conditions block the next one?

**How to read the result**
- **Skipped:** The report was attached ("Report attached (not a control).") and the result lists the gate of each wave. Or the report is turned off with `CAInventory.AttachReport = false`.
- **Investigate:** The report could not be built; the result says why.
- Open the pages from the CAInventory pack menu (Reports) or with the buttons on this result.

**How the pages are measured:** The 22 checks that the waves depend on are evaluated again inside this test, by the same functions as their own MP.CA.Inv rows, so the statuses match the rows of this run. A check that is manual by design (Emergency-06) needs your confirmation but does not block a wave. For the conditions about phishing-resistant admins and MFA registration, the user list decides the status, so one unregistered end user does not hold back the admin wave.

**Needs:** The Graph scopes of the 22 rollout checks; `reports/authenticationMethods/userRegistrationDetails`; `users` with `signInActivity` (Microsoft Entra ID P1 and `AuditLog.Read.All`; without them the last sign-in shows Unknown). Optional: Log Analytics through the Azure connection (or the `CA.Inv.LogAnalytics` connection) for observed method usage (without it, Observed shows Not measured). Optional setting `CAInventory.AttachReport` (default true).

**Not proven:** A Ready condition says the checks passed in this run; it is not proof that a policy is enforced. The registration report has latency.

**Privacy:** The Registration & methods page lists every member user with admin status, methods and last sign-in, including admins without a phishing-resistant method. Treat the Maester report as confidential. Maester leaves both pages out when you use `-RedactUserIdentity`.

<!--- Results --->
%TestResult%

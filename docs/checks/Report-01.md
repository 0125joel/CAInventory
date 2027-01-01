# Report-01: Rollout waves and registration report

Adds three pages to the Maester report: **Rollout waves** (per wave and per policy type: the conditions, their status and whether the wave may open), **Registration & methods** (every member user with registered methods, method minimum and last successful sign-in, plus the method matrix with observed usage) and **Policy impact** (per policy in the target set, who it blocked or would have blocked or prompted, from interactive and non-interactive sign-ins). This row is a report, not a control: it does not count toward the pass rate.

**Review question:** Which wave can open now, and which users or conditions block the next one?

**How to read the result**
- **Skipped:** The report was attached ("Report attached (not a control).") and the finding has a table with the gate of each wave and the conditions that are not ready. Or the report is turned off with `CAInventory.AttachReport = false`.
- **Investigate:** The report could not be built; the result says why.
- Open the pages from the CAInventory pack menu (Reports) or with the buttons on this result.

**How the pages are measured:**
- The 24 checks that the waves depend on are evaluated again inside this test, by the same functions as their own MP.CA.Inv rows, so the statuses match the rows of this run.
- With `CAInventory.TargetPolicyInclude` or `CAInventory.TargetPolicyExclude` set, the checks judge only the policies in that set. The waves count its report-only policies as On. A check's own row does the same, but says so when it passes only because of them.
- Emergency-06 is manual by design and Emergency-10 cannot read an alert in another tool. Without proof they need your confirmation, but do not block a wave.
- An inventory check (Auth-01, Auth-11) lists facts and gives no verdict, so it does not block a wave either. When it could not be read, it does. A condition with only an inventory check needs your confirmation.
- For phishing-resistant admins, Auth-12 decides the status, guest administrators and administrators without a registration row included.
- For MFA registration the user list decides, so one unregistered end user does not hold back the admin wave.
- External MFA counts as registered, on the Registration & methods page and in the End users wave, from one read. If the external MFA of a user that is not registered cannot be read, that user shows as Unknown with a warning that gives the count and the reason. Unknown is not a gap, and the wave shows Not assessed, not Ready, unless another user is a proven gap. A user that Graph no longer knows is left out.

**Needs:**
- The Graph scopes of the 22 rollout checks.
- `reports/authenticationMethods/userRegistrationDetails`, and `users` with `signInActivity` (Microsoft Entra ID P1 and `AuditLog.Read.All`; without them the last sign-in shows Unknown).
- Optional: Log Analytics through the Azure connection (or the `CA.Inv.LogAnalytics` connection) for observed method usage. Without it, Observed shows Not measured.
- For Policy impact: `auditLogs/signIns` (beta, interactive and non-interactive; `AuditLog.Read.All`, Microsoft Entra ID P1) and `Policy.Read.All` for the Conditional Access results in the log.
- Optional: the non-interactive sign-ins come from the `AADNonInteractiveUserSignInLogs` table in Log Analytics instead of Graph where the workspace holds them (much faster). The last two to three hours and the periods the workspace misses come from Graph, and the page says which periods and why Graph was used.
- Optional: `ThreatHunting.Read.All` (Microsoft Entra ID P2, and a role such as Security Reader) reads large missing periods from Microsoft Defender instead of the Graph sign-in log, which is faster. Without it the page uses the sign-in log.
- For external MFA: `policies/authenticationMethodsPolicy` and `users/{id}/authentication/externalAuthenticationMethods` (`UserAuthenticationMethod.Read.All`). Without them the users that depend on it show as Unknown.
- Optional settings `CAInventory.AttachReport` (default true), `CAInventory.TargetPolicyInclude`, `CAInventory.TargetPolicyExclude`, `CAInventory.ImpactLookbackDays` (default 14), `CAInventory.ImpactBlockThresholdPercent` (default 10) and `CAInventory.ImpactGraphOnly` (default false; true reads all non-interactive sign-ins from Graph and does not use Log Analytics).

**Not proven:** A Ready condition says the checks passed in this run; it is not proof that a policy is enforced. The registration report has latency.

Policy impact misses users who did not sign in during the window, shows log rows of an older version of a policy changed during the window, cannot test user actions in report-only, and has no data for workload identity policies. When the non-interactive source is Log Analytics, the page says that Log Analytics does not guarantee every record arrives, so a few sign-ins (a user with a single blocked sign-in, for example) can be missing; `CAInventory.ImpactGraphOnly` set to true reads everything from Graph.

**Privacy:** The Registration & methods page lists every member user with admin status, methods and last sign-in, including admins without a phishing-resistant method. The Policy impact page lists users per policy. Treat the Maester report as confidential. Maester leaves the pages out when you use `-RedactUserIdentity`.

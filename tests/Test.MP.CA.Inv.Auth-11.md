Summarizes the userRegistrationDetails report: how many users are MFA-registered, passwordless-capable, and phishing-resistant. Use this as a readiness report, not as the sole source of truth: it includes reporting latency.

**How to read the result**
- **Passed:** Registration report rows were returned and counted (MFA registered, passwordless capable, phishing-resistant heuristic, to review).
- **Investigate:** The registration report (missing user ID, methods or capability fields), role assignments or group members could not be read completely, or a role-assigned group no longer exists.
- **Skipped:** No report rows remain after guest and synchronization-account filtering.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** The report has latency and certificate-method capability can require review.

<!--- Results --->
%TestResult%

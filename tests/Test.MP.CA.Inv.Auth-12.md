Counts users who are MFA-capable but not registered, or an admin without a phishing-resistant method. An MFA-capable but unregistered user gets stuck once CA enforcement kicks in; an admin without a strong method is elevated risk.

**Review question:** Which of these users do we help before the wave opens?

**How to read the result**
- **Passed:** No administrator lacks a phishing-resistant method, and every administrator has a registration row. Users who are reported as MFA-capable but not registered are listed.
- **Failed:** One or more administrators have no source-recognized phishing-resistant method. This includes guest administrators: a guest without a phishing-resistant method in this tenant is Failed (decision of 2026-12-19).
- **Skipped:** No report rows remain after synchronization-account filtering. Also when an administrator has no row in the registration report, so a phishing-resistant method could not be checked; the result names that administrator. Also when data cannot be read.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** Report latency and certificate method interpretation remain limitations. A guest administrator's methods in its home tenant are not read.

<!--- Results --->
%TestResult%

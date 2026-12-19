Counts users who are MFA-capable but not registered, or an admin without a phishing-resistant method. An MFA-capable but unregistered user gets stuck once CA enforcement kicks in; an admin without a strong method is elevated risk.

**Review question:** Which of these users do we help before the wave opens?

**How to read the result**
- **Passed:** No administrator lacks a phishing-resistant method. Users who are reported as MFA-capable but not registered are listed.
- **Failed:** One or more administrators have no source-recognized phishing-resistant method.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data cannot be read.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** Report latency and certificate method interpretation remain limitations.

<!--- Results --->
%TestResult%

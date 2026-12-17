Counts users who are MFA-capable but not registered, or an admin without a phishing-resistant method. An MFA-capable but unregistered user gets stuck once CA enforcement kicks in; an admin without a strong method is elevated risk.

**Review question:** Which of these users do we help before the wave opens?

**How to read the result**
- **Passed:** No administrator lacks a phishing-resistant method, and no other user is MFA-capable but not registered.
- **Failed:** One or more administrators have no source-recognized phishing-resistant method.
- **Investigate:** No administrator gap, but other users are MFA-capable but not registered.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** Report latency and certificate method interpretation remain limitations.

<!--- Results --->
%TestResult%

Summarizes the userRegistrationDetails report: how many users are MFA-registered, passwordless-capable, and phishing-resistant. Use this as a readiness report, not as the sole source of truth: it includes reporting latency.

**How to read the result**
- **Skipped (Inventory, not a control):** Registration report rows were returned and counted in an overview table: registered for MFA, can sign in without a password, has a phishing-resistant method, needs review. A user needs review when they can do MFA but have not registered, or when an administrator has no phishing-resistant method. A method of an administrator from another organization (B2B member) does not count, as in Auth-12.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when the registration report (missing user ID, methods or capability fields), role assignments or group members could not be read completely, or a role-assigned group no longer exists.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`, `users` (the type of account of administrators); optional setting `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. The user account of an agent (`agentUser`) is left out, because it cannot register a method; `Auth-12` names one that holds a directory role.

**Not proven:** The report has latency. A phishing-resistant method is recognized by the same rule as Auth-12: the built-in strength, the methods policy and, for administrators only, the key restrictions of their passkeys. A user whose method cannot be established is counted apart; when the users cannot be read, that includes the administrators with a method.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

`MP.CA.Inv.Auth-12` judges the administrators without a phishing-resistant method and names them. `MP.CA.Inv.Identity-03` judges the members who cannot do MFA.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%

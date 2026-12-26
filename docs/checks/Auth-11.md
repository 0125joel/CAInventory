# Auth-11: Registration readiness

Summarizes the `userRegistrationDetails` report: how many users registered for MFA, can sign in without a password, and have a phishing-resistant method such as a passkey or Windows Hello for Business. It is a readiness report, not the only source of truth: it has a reporting delay.

**What counts**
- A user needs review when they registered for MFA with only methods that the methods policy does not allow, or when an administrator has no phishing-resistant method. Microsoft counts a user as able to do MFA only when a registered method is allowed.
- A method of an administrator from another organization (B2B member) does not count, as in `MP.CA.Inv.Auth-12`.
- A phishing-resistant method is recognized by the same rule as in Auth-12: the built-in strength, the methods policy and, for administrators only, the key restrictions of their passkeys.
- The user account of an agent (`agentUser`) is left out, because it cannot register a method. `Auth-12` names one that holds a directory role.

**How to read the result**
- **Skipped (Inventory, not a control):** Report rows were returned and counted in an overview table. A second table names the users that need review and why. A skip with nothing in the tenant to judge is marked Nothing to judge (V7, 26 December 2026), so a rollout wave does not wait for it.
- **Skipped:** No rows remain after guest and synchronization accounts are filtered out. Also when the report (user ID, methods or capability fields), role assignments or group members could not be read completely, or a role-assigned group no longer exists.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and schedule instances, `groups/{id}/transitiveMembers` and `users`. For the phishing-resistant method also `identity/conditionalAccess/authenticationStrength/policies`, `policies/authenticationMethodsPolicy` and `users/{id}/authentication/fido2Methods`. Permissions `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All`, `Group.Read.All`, `Policy.Read.All` and `UserAuthMethod-Passkey.Read.All`. Optional setting `CAInventory.TenantId`. Without Entra ID P2 or Governance (`subscribedSkus`), roles come from `roleManagement/directory/roleAssignments`.

**Not proven:** A user whose method cannot be established is counted apart. When the users cannot be read, that includes the administrators with a method.

`MP.CA.Inv.Auth-12` judges the administrators without a phishing-resistant method. `MP.CA.Inv.Identity-03` judges the members who cannot do MFA.

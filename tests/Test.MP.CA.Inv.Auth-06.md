A method that is on and registered, but shows no observable usage within the window. Candidate for phase-out, low severity, always review: a long tail of occasional usage can fall outside the window.

**How to read the result**
- **Passed:** Every method that is on and registered was used to sign in at least once in the window, and no usage is unmapped.
- **Investigate:** One or more enabled, registered methods have zero observed use in the window. The result lists them, and a person decides for each whether it can be turned off. No norm asks to turn off an unused method, so this is not a Failed result.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. A workspace that no longer exists counts as absent, and the reason names it. Also when the pack does not know a sign-in value and no unused method is found; the result names it. Also when a candidate method has no sign-ins and Log Analytics misses sign-ins in the window (`Log Analytics misses sign-ins`), or when the gaps could not be checked (`Log Analytics gaps not checked`), because the non-use is then not proven; the summary names the periods. Also when the matrix inputs could not be read.

**Needs:** The same inputs as the method matrix: Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, and `auditLogs/signIns` with `AuditLog.Read.All` for the periods Log Analytics misses); Azure ARM (`Read-CAInvArm`); Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays`, `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`. A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** This is not proof of complete log collection. Infrequent use, incomplete collection and the migration state of the methods policy must be considered before a method is phased out. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH. Gaps in Log Analytics are found with the non-interactive table: a silent period counts as a gap only when Graph has a non-interactive sign-in in it, or could not be asked. A short outage, a partial loss of sign-ins, and any period before the first non-interactive record in the workspace, unless the export started then, is not seen. The first 24 hours after the export started count as a gap. Azure Monitor does not guarantee that every log record arrives.

## How to fix

Decide for each method in the table:

- **Still needed**, for example as a backup or because someone uses it once a year: leave it on. The result stays Investigate, which is not an error.
- **Not needed:** ask the people who registered it whether they have another method. Then in the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Policies**, open the method and turn it off, first for a small group.

Never turn off the only strong method of an emergency account.

See [Manage authentication methods](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage).

<!--- Results --->
%TestResult%

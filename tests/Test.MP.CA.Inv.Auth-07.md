A method with demonstrable usage that does not appear in the allowedCombinations of the planned strength. That is a high-severity migration risk: those users lose their working sign-in method once it's enabled.

**How to read the result**
- **Passed:** Every observed method matches at least one returned strength combination, and no usage is unmapped or without a policy row.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. A workspace that no longer exists counts as absent, and the reason names it. Also Skipped when no authentication method use was observed in the window (nothing to compare). Also when no failing method was found, but a method in use has an unknown strength mapping or no policy row; the result names it. Also when the matrix inputs could not be read.
- **Passed over fewer days:** Log Analytics misses sign-ins from longer ago than Graph keeps (30 days with Entra ID P1), and every day since is complete. The result names the days it covers and the missing periods. A Failed result still covers the whole window.
- **Skipped (`Log Analytics misses sign-ins` or `Log Analytics gaps not checked`):** no failing method was found, but recent sign-ins are missing and could not be read from Graph, or the gaps could not be checked, so a method in use can be missing.
- **Failed:** An observed method has no mapped mode in any returned strength combination (checked first, so it wins over an unknown one).

**Needs:** The same inputs as the method matrix: Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, and `auditLogs/signIns` with `AuditLog.Read.All` for the periods Log Analytics misses); Azure ARM (`Read-CAInvArm`); Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays`, `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`. A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** It does not establish that the strength is enforced or that all usage was collected. The comparison uses all returned authentication strengths, not only those a policy enforces. Gaps in Log Analytics are found with the non-interactive table: a silent period counts as a gap only when Graph has a non-interactive sign-in in it, or could not be asked. A short outage, a partial loss of sign-ins, and any period before the first non-interactive record in the workspace, unless the export started then, is not seen. The first 24 hours after the export started count as a gap. Azure Monitor does not guarantee that every log record arrives.

## How to fix

The table lists methods that people use now and that no authentication strength accepts.

1. Find out who uses the method: in the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Monitoring & health** > **Sign-in logs**.
2. Help these people register a method that does count, such as a passkey, Windows Hello for Business or Microsoft Authenticator.
3. Require the strength only when they have moved. Start with a policy in Report-only to see who would be stopped.

See [Authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths).

<!--- Results --->
%TestResult%

# Auth-07: Every method in use fits an authentication strength

Looks for a method with real use that is in no allowed combination of an authentication strength. That is a high risk for a migration: those people lose their way to sign in once a strength is required.

**How to read the result**
- **Passed:** Every observed method matches a combination of at least one returned strength, and no usage is unmapped or without a policy row. A password is shown, but not judged: a strength accepts it only together with a second method.
- **Passed over fewer days:** Log Analytics misses sign-ins from longer ago than Graph keeps (30 days with Entra ID P1), and every day since is complete. The summary names the days it covers and a line names the missing periods. A Failed result still covers the whole window.
- **Failed:** An observed method has no mapped mode in any returned strength. That includes a certificate when your tenant treats every certificate as one factor, which is the default, and no strength accepts that. This is checked first, so it wins over an unknown one.
- **Skipped (no source):** no Azure context matches `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with the interactive and non-interactive sign-in categories is available. A workspace that no longer exists counts as absent, and the reason names it. Also when the inputs could not be read.
- **Skipped (no use):** No sign-in with a known method was observed, or only sign-ins with a password, so there is nothing to compare.
- **Investigate:** No method failed, but the pack does not know a method or sign-in value, a method in use has no policy row, or the rules of the tenant decide per certificate. The finding names it.
- **Skipped (`Log Analytics misses sign-ins` or `Log Analytics gaps not checked`):** No method failed, but recent sign-ins are missing and could not be read from Graph, or the gaps could not be checked.

**Needs:**
- Graph: the authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups. Permissions `Policy.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All` and `Group.Read.All`.
- Graph `auditLogs/signIns` (`AuditLog.Read.All`) for the periods that Log Analytics misses.
- Azure ARM (`Read-CAInvArm`) for the diagnostic settings.
- Log Analytics, through the Azure connection or the optional `CA.Inv.LogAnalytics` connection, with read access such as Log Analytics Reader.
- Settings `CAInventory.LookbackDays` (1-90), `CAInventory.WorkspaceId` and optional `CAInventory.TenantId`.

A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** The check does not show that a strength is enforced or that all use was collected. It compares with all returned strengths, not only those a policy enforces. The use of external MFA is not measured: the sign-in log name for it is not known, so it is not guessed.

Gaps in Log Analytics are found with the non-interactive table. A silent period counts as a gap only when Graph has a non-interactive sign-in in it, or could not be asked.

A short outage or a partial loss of sign-ins is not seen. Nor is any period before the first non-interactive record in the workspace, unless the export started then. The first 24 hours after the export started count as a gap. Azure Monitor does not guarantee that every log record arrives.

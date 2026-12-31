# Auth-07: Methods in use that fit no authentication strength

Looks for a method with real use that is in no allowed combination of an authentication strength. That is a high risk for a migration: those people lose their way to sign in once a strength is required.

**How to read the result**
- **Skipped (Inventory, not a control):** The table lists the methods in use in the window, the methods that fit no authentication strength first. The summary says how many methods in use fit no strength, or that every method in use fits one, or that no use was seen. When a method or value is not known to the pack, it says that this check cannot tell. A password is shown, but not judged: a strength accepts it only together with a second method.
- **Facts below the table:** Values that the pack does not know, and sign-ins that may be missing. When sign-ins can be missing, the summary adds "Sign-ins can be missing."
- **Investigate, no source:** no Azure context matches `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with the interactive and non-interactive sign-in categories is available. A workspace that no longer exists counts as absent, and the reason names it.
- **Investigate:** The methods policy, the authentication strengths or the sign-in logs could not be read.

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

# Auth-06: Methods that are on but not used

Finds methods that are on and registered but show no sign-in in the window. They are candidates to phase out. The check only lists them (Inventory, not a control), and always needs a review: occasional use can fall outside the window.

**Not judged:** email, which members use only to reset a password (Microsoft Learn), and Temporary Access Pass, which is a way to register and which `MP.CA.Inv.Auth-03` asks for. Methods that are on and that nobody registered are named.

**How to read the result**
- **Skipped (Inventory, not a control):** The table lists the methods that are on and registered and had no sign-in in the window (candidates), with their registered users. The summary says how many there are. When a sign-in value is unknown or two methods share one value, it says only that no sign-in was recognized. When every such method was used, the table lists the used methods instead, and the summary says so.
- **Skipped (Inventory, not a control), no registered method:** Nobody registered a method that is on, apart from the two that are not judged.
- **Investigate, no source:** no Azure context matches `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with the interactive and non-interactive sign-in categories is available. A workspace that no longer exists counts as absent, and the reason names it.
- **Facts below the table:** Missing sign-ins, a sign-in value that the pack does not know, and hardware and software OATH tokens (one sign-in value for both). When sign-ins can be missing, the summary adds "Sign-ins can be missing." A candidate with unknown use shows "Not known" in its cell.
- **Investigate:** The methods policy, the registration report or the sign-in logs could not be read.

**Needs:**
- Graph: the authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups. Permissions `Policy.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All` and `Group.Read.All`.
- Graph `auditLogs/signIns` (`AuditLog.Read.All`) for the periods that Log Analytics misses.
- Azure ARM (`Read-CAInvArm`) for the diagnostic settings.
- Log Analytics, through the Azure connection or the optional `CA.Inv.LogAnalytics` connection, with read access such as Log Analytics Reader.
- Settings `CAInventory.LookbackDays` (1-90), `CAInventory.WorkspaceId` and optional `CAInventory.TenantId`.

A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** Log collection is not proven complete. Only sign-ins of members are read. A phone number or app that someone keeps to reset a password looks unused here. Consider rare use and the migration state of the methods policy before you phase a method out. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH. When software OATH has sign-ins and hardware OATH has none, the result says that the two cannot be told apart.

Gaps in Log Analytics are found with the non-interactive table. A silent period counts as a gap only when Graph has a non-interactive sign-in in it, or could not be asked.

A short outage or a partial loss of sign-ins is not seen. Nor is any period before the first non-interactive record in the workspace, unless the export started then. The first 24 hours after the export started count as a gap. Azure Monitor does not guarantee that every log record arrives.

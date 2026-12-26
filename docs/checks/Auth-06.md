# Auth-06: No unused method is still on

Finds methods that are on and registered but show no sign-in in the window. They are candidates to phase out, at low severity. Always review them: occasional use can fall outside the window.

**Not judged:** email, which members use only to reset a password (Microsoft Learn), and Temporary Access Pass, which is a way to register and which `MP.CA.Inv.Auth-03` asks for. Methods that are on and that nobody registered are named.

**How to read the result**
- **Passed:** Every method that is on and registered was used at least once in the window. A sign-in value that the pack does not know changes nothing then. The table lists the methods.
- **Investigate:** One or more such methods had no use. A person decides for each whether it can be turned off. No norm asks for this, so it is not a Failed result.
- **Investigate (unknown value):** The pack does not know a sign-in value, and a method that is on and registered has no known use. The finding names the value. Missing sign-ins still give Skipped first.
- **Skipped (no source):** no Azure context matches `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with the interactive and non-interactive sign-in categories is available. A workspace that no longer exists counts as absent, and the reason names it. Also when the inputs could not be read.
- **Skipped (no registered method):** Nobody registered a method that is on, apart from the two that are not judged.
- **Skipped (`Log Analytics misses sign-ins` or `Log Analytics gaps not checked`):** A candidate has no sign-ins, but sign-ins can be missing. The finding names the periods.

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

# Auth-05: Method matrix per method

Combines four facts for each method: allowed (policy), registered (report), eligible (strength) and used (sign-ins). It shows what you can turn off and who that affects.

Windows Hello for Business has no row in the methods policy, because Intune or Group Policy sets it up. It gets its own row with the status "Managed outside the methods policy". Like password, it is listed but not counted. Missing sign-ins show as not measured, never as zero.

A password fits a strength only together with a second method. A certificate counts by the mode that the tenant gives it: single-factor is the default, and rules can differ from it. External MFA has a row with its own name. It fits no strength, and the registration report leaves out its users (Microsoft Learn).

**How to read the result**
- **Skipped (Inventory, not a control):** The matrix was built: one row per method with On or Off, registered users, strength fit and sign-ins in the window. An observed method without a policy row gets its own row. Lines below the table count the methods without a policy row and the users without a preferred method. A method or sign-in value that the pack does not know is a fact: it is named under **Unknown to this pack** below the table, and the table is shown as usual.
- **Investigate, no source:** no Azure context matches `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with the interactive and non-interactive sign-in categories is available. A workspace that no longer exists counts as absent, and the reason names it.
- **Investigate:** An input could not be read, such as no usage rows, or the method or strength list could not be built.

When Log Analytics misses sign-ins, the finding names the periods and says whether they were read from Graph. Graph fills only the interactive sign-ins, so non-interactive ones (mostly passwords) can be missing from those periods.

**Needs:**
- Graph: the authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups. Permissions `Policy.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All` and `Group.Read.All`.
- Graph `auditLogs/signIns` (`AuditLog.Read.All`) for the periods that Log Analytics misses.
- Azure ARM (`Read-CAInvArm`) for the diagnostic settings.
- Log Analytics, through the Azure connection or the optional `CA.Inv.LogAnalytics` connection, with read access such as Log Analytics Reader.
- Settings `CAInventory.LookbackDays` (1-90), `CAInventory.WorkspaceId` and optional `CAInventory.TenantId`.

A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** Retention and collection completeness are not proven. The migration state is that of the authentication methods policy. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH.

Gaps in Log Analytics are found with the non-interactive table. A silent period counts as a gap only when Graph has a non-interactive sign-in in it, or could not be asked.

A short outage or a partial loss of sign-ins is not seen. Nor is any period before the first non-interactive record in the workspace, unless the export started then. The first 24 hours after the export started count as a gap. Azure Monitor does not guarantee that every log record arrives.

`MP.CA.Inv.Auth-06` lists the methods that nobody used, `MP.CA.Inv.Auth-07` the methods that fit no strength.

Checks whether there is an enabled CA policy that enforces Token Protection (sessionControls.secureSignInSession). Microsoft's own deployment guide recommends this for Exchange Online, SharePoint Online and Teams, starting with a small pilot group on Windows devices that are registered or joined to Entra ID (learn.microsoft.com/entra/identity/conditional-access/deployment-guide-token-protection-windows, verified 12-09-2026); limits the impact of token theft on critical resources. The check reads the policies from v1.0 and only falls back to beta when no v1.0 policy carries the field.

**How to read the result**
- **Passed:** at least one enabled policy has token protection (`secureSignInSession`) turned on.
- **Failed:** no enabled policy has it turned on. This includes the case where the field is missing and the case where there are no policies at all.
- **Investigate:** no policies were returned.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies` (always read from beta: the v1.0 list leaves out policies that use beta-only settings); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** complete user, client or application coverage.

<!--- Results --->
%TestResult%

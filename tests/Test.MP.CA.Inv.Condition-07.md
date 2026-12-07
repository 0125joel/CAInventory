Checks whether an enabled CA policy blocks device code flow for all users on all resources, using the authentication flows condition. Device code flow is a high-risk method that can be part of a phishing attack, and Microsoft recommends blocking it wherever possible. Authentication transfer is reported as information only: Microsoft advises blocking it unless there is a business need to move a signed-in session to a mobile device. A device code policy on all resources should exclude the Device Registration Service.

**Review question:** Should these authentication flows be allowed?

**How to read the result**
- **Passed:** an enabled policy has device code flow in its authentication flows condition, includes all users, targets all resources and blocks access.
- **Failed:** no such policy exists. The summary says whether device code flow is unrestricted, only covered by report-only or disabled policies, or only blocked for a narrow scope.
- **Investigate:** the policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** other conditions on the policy (platform, location, client app, risk), who is excluded, and whether a legitimate device code use such as the Device Registration Service is exempted. Emergency-account exclusions are expected and do not fail the check.

<!--- Results --->
%TestResult%

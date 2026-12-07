Checks whether an enabled CA policy blocks device platforms that are unknown or unsupported. Microsoft recommends creating a policy that includes any device, excludes the platforms you support (Android, iOS, Windows, macOS, Linux) and blocks access, for example to stop access from Chrome OS or other unsupported clients.

**Review question:** Should access from unsupported device platforms be blocked?

**How to read the result**
- **Passed:** the table lists the matching policies and the platforms they exclude. An enabled block policy for all users and all resources includes any device platform (`all`) and excludes at least one specific platform.
- **Failed:** no such policy exists, or it is only report-only or disabled.
- **Investigate:** the policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**Not proven:** that the excluded platforms match the platforms you support, exclusions (emergency accounts are expected) and other conditions. The platform condition is based on user agent strings and can be spoofed, so it does not replace device compliance or app protection policies.

<!--- Results --->
%TestResult%

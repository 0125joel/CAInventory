Summarizes the session controls from the CA policies: sign-in frequency, persistent browser, app enforced restrictions, cloud app security. Those determine how long a session stays valid: too tight causes prompt fatigue, too loose undermines the benefit.

**How to read the result**
- **Passed:** at least one enabled policy has `signInFrequency`, `persistentBrowser`, `applicationEnforcedRestrictions` or `cloudAppSecurity` enabled as a session control. The finding lists them in plain words. Policies that are off or report-only and set a session control are listed too, marked as not counted.
- **Failed:** no enabled policy has one of these session controls (policies that are off or report-only are listed as not counted). CIS Microsoft 365 Foundations Benchmark 5.2.2.4 asks for at least a sign-in frequency and no persistent browser session for administrators.
- **Skipped:** The policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** that the session controls fit the users and apps the policy targets, or that the values are right for the organization. Only enabled policies count; a policy that is off or report-only applies no session control.

<!--- Results --->
%TestResult%

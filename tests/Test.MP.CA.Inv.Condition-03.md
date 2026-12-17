Summarizes the session controls from the CA policies: sign-in frequency, persistent browser, app enforced restrictions, cloud app security. Those determine how long a session stays valid: too tight causes prompt fatigue, too loose undermines the benefit.

**Review question:** Do these session settings match how long a session should last?

**How to read the result**
- **Passed:** at least one enabled policy has `signInFrequency`, `persistentBrowser`, `applicationEnforcedRestrictions` or `cloudAppSecurity` enabled as a session control. The finding lists them in plain words. Policies that are off or report-only and set a session control are listed too, marked as not counted.
- **Investigate:** no enabled policy has one of these session controls (policies that are off or report-only are listed as not counted).
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** that the session controls fit the users and apps the policy targets, or that the values are right for the organization. Only enabled policies count; a policy that is off or report-only applies no session control.

<!--- Results --->
%TestResult%

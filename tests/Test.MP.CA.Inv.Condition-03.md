Summarizes the session controls from the CA policies: sign-in frequency, persistent browser, app enforced restrictions, cloud app security. Those determine how long a session stays valid: too tight causes prompt fatigue, too loose undermines the benefit.

**Review question:** Do these session settings match how long a session should last?

**How to read the result**
- **Passed:** at least one policy, in any state (the finding lists them in plain words), has `signInFrequency`, `persistentBrowser`, `applicationEnforcedRestrictions` or `cloudAppSecurity` enabled as a session control.
- **Investigate:** no policy has one of these session controls, or the policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** enforcement, because non-enabled policies are included.

<!--- Results --->
%TestResult%

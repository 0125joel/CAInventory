Continuous Access Evaluation revokes a session almost immediately when an account is disabled, the password changes, or risk rises; without CAE a token stays valid until it expires. It's on by default, so a policy that sets it to disabled is a deliberate weakening that deserves a reason. When a policy enables strict location enforcement, all traffic must come from known, owned egress addresses recorded as a named location; with shared or undeterminable egress you instead lock out trusted users. This setting only exists in the beta version of Graph.

**Review question:** Do you want to leave Continuous Access Evaluation as is for this policy?

**How to read the result**
- **Passed:** No policy that is on changes the CAE mode, so CAE runs with standard location enforcement (the default). Policies in report-only or off that set a mode are listed.
- **Investigate:** A policy that is on turns CAE off, or enforces strict location (`strictLocation` or `strictEnforcement`), or uses a mode this check does not recognize. Turning it off needs a documented reason; strict location needs dedicated, known egress IP addresses in IP-based named locations and a test on a small group first.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies` (beta); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** whether your egress IP addresses are really dedicated and all in named locations. Policies in report-only or off are listed but never need a decision.

<!--- Results --->
%TestResult%

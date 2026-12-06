Continuous Access Evaluation revokes a session almost immediately when an account is disabled, the password changes, or risk rises; without CAE a token stays valid until it expires. It's on by default, so a policy that sets it to disabled is a deliberate weakening that deserves a reason. When a policy enables strict location enforcement, all traffic must come from known, owned egress addresses recorded as a named location; with shared or undeterminable egress you instead lock out trusted users. This setting only exists in the beta version of Graph.

**Review question:** Do you want to leave Continuous Access Evaluation as is for this policy?

**How to read the result**
- **Passed:** no policy, in any state, specifies a CAE mode other than `strictEnforcement`.
- **Investigate:** at least one policy specifies another mode (disabled, strict-location or unrecognized), or the policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies` (beta); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** policies without a CAE mode, which use tenant defaults.

<!--- Results --->
%TestResult%

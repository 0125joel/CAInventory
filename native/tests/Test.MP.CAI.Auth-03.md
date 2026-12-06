A Temporary Access Pass is a temporary code that lets someone without a registered method sign in anyway and register a strong method from there. Microsoft explicitly intends it for that. Without that path, a phishing-resistant policy for anyone who hasn't registered anything yet isn't a tightening but a closed door, and that hits both admins without a method and the tail of the user population. Note: a Temporary Access Pass itself is not phishing-resistant, so bootstrapping must be finished before you enable such a policy.

**Review question:** Do you want to use Temporary Access Pass to bootstrap people?

**How to read the result**
- **Passed:** The Temporary Access Pass configuration has state `enabled`.
- **Investigate:** Temporary Access Pass is missing or not enabled, or the policy could not be read.
- **Skipped:** No method configurations were returned.

**Needs:** Graph `policies/authenticationMethodsPolicy`; optional setting `CAInventory.TenantId`.

**Not proven:** Targeting and lifetime are not checked; TAP is not phishing-resistant.

<!--- Results --->
%TestResult%

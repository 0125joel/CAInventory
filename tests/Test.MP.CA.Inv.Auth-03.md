A Temporary Access Pass is a temporary code that lets someone without a registered method sign in anyway and register a strong method from there. Microsoft explicitly intends it for that. Without that path, a phishing-resistant policy for anyone who hasn't registered anything yet isn't a tightening but a closed door, and that hits both admins without a method and the tail of the user population. Note: a Temporary Access Pass itself is not phishing-resistant, so bootstrapping must be finished before you enable such a policy.

**Review question:** Do you want to use Temporary Access Pass to bootstrap people?

**How to read the result**
- **Passed:** The Temporary Access Pass configuration is on. The result shows its default and longest lifetime, whether a code works once, and who it targets.
- **Investigate:** Temporary Access Pass is missing or not enabled.
- **Skipped:** No method configurations were returned. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Targeting and lifetime are shown but not judged; TAP is not phishing-resistant, so bootstrapping has to be finished before a phishing-resistant policy is enabled.

<!--- Results --->
%TestResult%

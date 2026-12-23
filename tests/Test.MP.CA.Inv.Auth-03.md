A Temporary Access Pass is a temporary code that lets someone without a registered method sign in anyway and register a strong method from there. Microsoft explicitly intends it for that. Without that path, a phishing-resistant policy for anyone who hasn't registered anything yet isn't a tightening but a closed door, and that hits both admins without a method and the tail of the user population. Microsoft Learn explains the method and gives no line on targets or use; it also describes codes that work more than once. Microsoft's Zero Trust Assessment asks for all users (test 21845) and for one-time use (test 21846), so those decide. Test 21845 also wants a policy on security info registration; `MP.CA.Inv.Identity-22` judges that. Note: a Temporary Access Pass itself is not phishing-resistant, so bootstrapping must be finished before you enable such a policy.

**How to read the result**
- **Passed:** The Temporary Access Pass configuration is on, it targets all users and a code works only once. The result shows its default and longest lifetime, whether a code works once, who it targets and how many targets are excluded.
- **Failed:** Temporary Access Pass is missing or not enabled. Also when it is on but does not target all users, or a code can be used more than once; the summary names each gap. Excluded targets are shown in the table and do not change the verdict.
- **Skipped:** No method configurations were returned. Also when the policy could not be read. Also when the setting for one-time use was not returned and nothing else fails.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials); optional setting `CAInventory.TenantId`.

**Not proven:** Lifetime and the excluded targets are only shown; they do not change the verdict. Whether a policy on security info registration exists is left to `MP.CA.Inv.Identity-22`. TAP is not phishing-resistant, so bootstrapping has to be finished before a phishing-resistant policy is enabled.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Policies** > **Temporary Access Pass**.
2. **Not turned on:** set **Enable** to on.
3. **Not for everyone:** under **Include**, select **All users**.
4. **A code works more than once:** under **Configure**, set **Require one-time use** to **Yes**.

With one-time use, a person has to finish registering within 10 minutes after signing in with the code. Tell your service desk, because they give out the codes. They must check who is asking before they do.

See [Configure Temporary Access Pass](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass).

<!--- Results --->
%TestResult%

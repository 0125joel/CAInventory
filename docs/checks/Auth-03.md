# Auth-03: Temporary Access Pass as a bootstrap path

A Temporary Access Pass (TAP) is a temporary code. It lets someone without a registered method sign in and register a strong method. Microsoft intends it for that.

Without that path, a phishing-resistant policy closes the door for anyone who has not registered anything yet. That hits administrators without a method and the last group of users.

**What counts**
- Microsoft Learn explains the method and sets no line on targets or use. It also describes codes that work more than once.
- The Microsoft Zero Trust Assessment asks for all users (test 21845) and for one-time use (test 21846), so those decide.
- Test 21845 also wants a policy on security info registration. `MP.CA.Inv.Identity-22` judges that.
- A Temporary Access Pass is not phishing-resistant. Finish the bootstrap before you enable a phishing-resistant policy.

**How to read the result**
- **Passed:** TAP is on, targets all users and a code works only once. The table shows the default and longest lifetime, one-time use, the targets and the number of excluded targets. The conclusion names excluded groups.
- **Failed:** TAP is missing or off. Also when it does not target all users, or a code can be used more than once. The summary names each gap. Excluded targets are shown and do not change the verdict.
- **Skipped:** No method settings were returned, or the policy could not be read. Also when the setting for one-time use was not returned and nothing else fails.

**Needs:** Graph `policies/authenticationMethodsPolicy`, permission `Policy.Read.All` (beta: v1.0 leaves out hardware OATH tokens, password and federated identity credentials). Optional setting `CAInventory.TenantId`.

**Not proven:** Lifetime and excluded targets are only shown. Whether a policy on security info registration exists is left to `MP.CA.Inv.Identity-22`.

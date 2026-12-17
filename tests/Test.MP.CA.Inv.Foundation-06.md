Records whether a policy is on, running in report-only mode, or off. Useful to know: report-only enforces nothing yet, it only observes.

**How to read the result**
- **Passed:** Without a target set: the CA policies could be read; the test records the policy states and has no other condition. With a target set (`CAInventory.TargetPolicyInclude` or `CAInventory.TargetPolicyExclude`): every policy in the set is on.
- **Failed:** Only with a target set: one or more policies in the set are in report-only or off, or no policy matched the set. The table lists the policies that are not on first. The other checks judge the design of the set as if report-only policies were on, so this check tells whether that design protects anyone yet.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Settings `CAInventory.TargetPolicyInclude` and `CAInventory.TargetPolicyExclude` (optional), `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Without a target set, enabled, report-only and disabled are not security verdicts. With one, a policy that is on is not proof that its design is right; the other checks judge that.

<!--- Results --->
%TestResult%

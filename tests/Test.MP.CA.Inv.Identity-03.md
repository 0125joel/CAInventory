Cross-checks the users within an enabled 'All users' CA policy (minus explicit exclusions) against isMfaCapable from userRegistrationDetails. A user who is not MFA-capable gets stuck once the policy is enforced. Reporting latency in the source makes this a check to confirm, not a hard verdict.

**Review question:** Will this user be able to sign in once the policy enforces MFA?

**How to read the result**
- **Passed:** Every enabled member in enabled all-users CA scope, excluding sync identities and confirmed exclusions, is MFA-capable.
- **Investigate:** A member is not MFA-capable (the table lists them with their last sign-in over a 90-day window; dormant accounts are cleanup items), registration data is missing for a member, or a policy has role exclusions that are not expanded.
- **Skipped:** No enabled all-users policy exists. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `reports/authenticationMethods/userRegistrationDetails`, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Registration capability is not enforcement assurance. Sync identities and confirmed direct or group exclusions are left out of the check.

<!--- Results --->
%TestResult%

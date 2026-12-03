Cross-checks the users within an enabled 'All users' CA policy (minus explicit exclusions) against isMfaCapable from userRegistrationDetails. A user who is not MFA-capable gets stuck once the policy is enforced. Reporting latency in the source makes this a check to confirm, not a hard verdict.

**Review question:** Will this user be able to sign in once the policy enforces MFA?

<!--- Results --->
%TestResult%

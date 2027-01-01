Legacy clients such as IMAP and POP cannot do MFA. Attackers use them to try stolen passwords, and An MFA policy stops them only where it applies to all client apps.

**Not proven:** that nobody uses legacy authentication. Only the sign-ins in the log window are seen.

[Which sign-ins count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-09.md).

## How to fix

Move the users and apps to modern authentication, then block legacy authentication.

See [Block legacy authentication](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication).

<!--- Results --->
%TestResult%

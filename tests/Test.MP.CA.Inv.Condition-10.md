Legacy clients such as IMAP, POP and SMTP cannot do MFA. While they are not blocked, a stolen or guessed password is enough to sign in.

**Not proven:** that legacy protocols are closed for excluded users, or that they are turned off in Exchange Online.

[Which policies and sign-ins count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-10.md).

## How to fix

Block Exchange ActiveSync clients and other legacy clients for all users and all resources, after you checked who still uses them. See [Block legacy authentication](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication).

<!--- Results --->
%TestResult%

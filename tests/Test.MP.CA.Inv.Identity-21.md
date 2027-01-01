A guest account without MFA falls to a stolen password, and that guest can reach what you shared with them. For guests who sign in with a one-time passcode, Google or a Microsoft account only the grant control Require multifactor authentication works.

**Not proven:** That a guest can meet the requirement: an MFA claim from their home tenant only counts when you trust it.

[Which users and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-21.md).

## How to fix

Require multifactor authentication, or block, for all guests and other external users on all resources. See [Conditional Access for external users](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access).

<!--- Results --->
%TestResult%

Microsoft does not support approved client apps or app protection policies for external users, because only their home tenant can manage their device. Such a policy blocks them. This is a loss of access, not a way in for an attacker.

**Not proven:** B2B direct connect users are not in your directory, so a policy that reaches only them is not judged.

[Which users and policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-24.md).

## How to fix

Exclude guest or external users from the policy and protect them with controls that work for them, such as MFA. A policy that asks for an approved client app can only be turned off or deleted since June 30, 2026, so replace it with a new policy. See [Conditional Access for external users](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access#mobile-application-management-policies).

<!--- Results --->
%TestResult%

Microsoft retired the approved client app control. A policy that uses it can no longer be changed, so you cannot repair or tune it when something goes wrong.

**Not proven:** that disabled policies are free of this control; they are not checked.

[Which policies count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-08.md).

## How to fix

Replace the policy with one that requires an app protection policy, then turn the old one off.

See [Migrate approved client app to app protection policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app).

<!--- Results --->
%TestResult%

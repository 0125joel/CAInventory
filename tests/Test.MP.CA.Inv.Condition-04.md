An attacker who steals a sign-in token can replay it on another device, without password or MFA. Token protection binds the token to the device.

**Not proven:** that the devices and clients support token protection, or that enough users are targeted.

[Which policies and apps count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-04.md).

## How to fix

Require token protection for Exchange Online, SharePoint Online and Teams, starting with a pilot group.

See [Deploy token protection on Windows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows).

<!--- Results --->
%TestResult%

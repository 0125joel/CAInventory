An emergency account on your own domain depends on federation and DNS, which may be exactly what fails.

**Not proven:** that the account is cloud-only; Emergency-02 looks at that.

[Which domain counts, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Emergency-09.md).

## How to fix

Move each emergency account to your onmicrosoft domain (.onmicrosoft.com, or .onmicrosoft.us for US Government) and test it. See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%

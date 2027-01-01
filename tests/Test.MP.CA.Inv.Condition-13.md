With authentication transfer a QR code moves a signed-in session from a PC to a mobile device, without a password or new MFA. Whoever uses that PC session can take it to a device of their own.

**Not proven:** which of your apps support authentication transfer.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-13.md).

## How to fix

Block the authentication transfer flow for all users and all resources, or accept and record a business need. See [Block authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows#authentication-transfer-policies).

<!--- Results --->
%TestResult%

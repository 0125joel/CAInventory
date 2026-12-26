An administrator without a phishing-resistant method can be tricked into handing over a sign-in, or is locked out once a policy requires such a method. A user who registered only methods that are not allowed gets stuck at enforcement.

**Not proven:** that a registered method is actually used, or that a method in another tenant exists.

[Which administrators count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-12.md).

## How to fix

Let each administrator register a passkey, security key or Windows Hello for Business before a policy requires it.

See [Enable passkeys (FIDO2)](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2).

<!--- Results --->
%TestResult%

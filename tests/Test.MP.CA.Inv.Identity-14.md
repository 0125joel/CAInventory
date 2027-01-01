Trusting a partner tenant means that your policies accept its MFA or device claim. A weak partner then becomes a way in.

**Not proven:** that a partner's own MFA is strong. The check reads the trust setting, not the partner's methods. The default setting is judged for every organization without its own setting; if it trusts MFA the result is Failed.

[Which partners count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-14.md).

## How to fix

Keep trust only for partners you know, and clear the claims for the others.

See [Manage cross-tenant access settings](https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration).

<!--- Results --->
%TestResult%

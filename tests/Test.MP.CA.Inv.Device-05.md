When devices without a compliance policy count as compliant, an unchecked device passes 'require compliant device'.

**Not proven:** that any single device has a compliance policy; only the tenant setting is read.

[What the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-05.md).

## How to fix

Mark devices with no compliance policy as not compliant, after every platform has a policy.

See [Compliance policy settings](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview).

<!--- Results --->
%TestResult%

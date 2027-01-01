A token or cookie stolen from an unmanaged device works elsewhere. A limited sign-in frequency shortens that time, and no persistent browser session leaves no cookie behind. A policy that excludes Exchange Online, SharePoint Online, Teams or the Office 365 app group does not count, because the limits do not hold for those apps.

**Not proven:** anything about sign-in frequency on managed devices, or about mobile apps.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-15.md).

## How to fix

Give unmanaged devices a sign-in frequency of 7 days or less and a browser session that is never persistent. See [Require reauthentication and disable browser persistence](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-persistent-browser).

<!--- Results --->
%TestResult%

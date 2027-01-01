An unattended browser stays signed in to Outlook on the web and SharePoint. Someone else at that device can then reach company data.

**Not proven:** that everyone is signed out, for example not users who chose Stay signed in or use single sign-on on a joined device.

[When the result passes, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-16.md).

## How to fix

Set the idle session timeout in the Microsoft 365 admin center to 3 hours or less. See [Idle session timeout](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/idle-session-timeout-web-apps).

<!--- Results --->
%TestResult%

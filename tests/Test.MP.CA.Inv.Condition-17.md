An attacker with a valid session can collect files from SharePoint and OneDrive. A file downloaded to an unmanaged device is out of your control.

**Not proven:** what Defender, SharePoint and Exchange settings do, or that Anyone links, desktop apps and sync are limited.

[Which routes count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-17.md).

## How to fix

Block downloads on unmanaged devices, or keep those devices away. Without Defender for Cloud Apps, SharePoint can [allow limited, web-only access](https://learn.microsoft.com/en-us/sharepoint/control-access-from-unmanaged-devices). See [Create session policies](https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad).

<!--- Results --->
%TestResult%

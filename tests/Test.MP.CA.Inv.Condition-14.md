With a stolen password or session an attacker can enroll a device of their own for a user, and then pass policies that trust managed devices. MFA every time asks for new proof at enrollment.

**Not proven:** that Intune enrollment restrictions and enrollment methods are safe.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-14.md).

## How to fix

Require MFA with sign-in frequency every time for Microsoft Intune Enrollment, for all users. See [MFA for Intune device enrollments](https://learn.microsoft.com/en-us/intune/device-enrollment/configure-multifactor-authentication).

<!--- Results --->
%TestResult%

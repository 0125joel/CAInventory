Without a trusted named location, Entra ID Protection cannot tell sign-ins from your own networks apart, so its risk calculation is less accurate. Microsoft Learn calls the trusted location a choice; this check asks for one.

**Not proven:** whether a trusted location is marked trusted for a good reason, and whether its addresses are still the ones of a network that you manage.

[Which locations count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-01.md).

## How to fix

Mark the public addresses of an office or network that you manage as a trusted location: in **Entra ID** > **Conditional Access** > **Named locations**, open or create the location and select **Mark as trusted location**.

See [Network assignment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network).

<!--- Results --->
%TestResult%

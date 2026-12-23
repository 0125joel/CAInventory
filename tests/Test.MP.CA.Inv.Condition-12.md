A policy that uses the compliant network only works when Global Secure Access sends its signal to Conditional Access. Without it the policy does not do what you expect.

**Not proven:** that your traffic goes through Global Secure Access, or that the policies cover the users and resources you intend.

[When the result passes, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Condition-12.md).

## How to fix

Turn on Conditional Access signaling in Global Secure Access under Adaptive access. See [Compliant network check](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network).

<!--- Results --->
%TestResult%

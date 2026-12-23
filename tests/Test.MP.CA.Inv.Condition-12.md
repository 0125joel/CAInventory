Checks whether the compliant network condition (Global Secure Access) is enabled and used by CA. Precheck via the automatically created named location "All Compliant Network Locations": if it's missing, the condition was never enabled and the check is skipped. If it exists, the Global Secure Access settings are read from the beta endpoint, which is preview and varies by target cloud; an unreadable endpoint gives Skipped.

**Review question:** Do you want to use Global Secure Access as a compliant network?

**How to read the result**
- **Passed:** a compliant network location exists and Global Secure Access signaling for Conditional Access (`signalingStatus`) is `enabled`. The table adds, as context, the enabled policies that include or exclude the compliant network location; that list does not change the verdict.
- **Failed:** a compliant network location exists, but `signalingStatus` is `disabled`.
- **Skipped:** no compliant-network named location exists. Also when data cannot be read. Also when the Global Secure Access settings return no `signalingStatus`, or a value other than `enabled` or `disabled`.

**Needs:** Graph `identity/conditionalAccess/namedLocations` (beta: the compliant network location is a beta-only type), `networkAccess/settings/conditionalAccess` (beta, `signalingStatus`) and `identity/conditionalAccess/policies` (beta, for the context list); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** whether the policies that use the compliant network location cover the users and resources you intend, and whether your traffic actually goes through Global Secure Access; the policy list is context, and reviewing it stays a review item. Report-only and disabled policies are not listed.

## How to fix

**Signaling is off:**

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Global Secure Access** > **Settings** > **Session management** > **Adaptive access**.
2. Turn on **Enable Conditional Access Signaling for Microsoft Entra ID**.
3. Check that the clients send their traffic through Global Secure Access before a policy requires the compliant network. Everyone else is blocked by such a policy.

**You do not use Global Secure Access:** nothing to fix. Without the compliant network location the check is Skipped.

See [Compliant network check](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network).

<!--- Results --->
%TestResult%

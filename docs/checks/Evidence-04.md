# Evidence-04: Diagnostic settings for Entra logs

Checks whether Entra sign-in and audit logs flow to a destination you keep: a Log Analytics workspace, a storage account, an event hub or a partner solution.

Without it you depend on Graph retention: seven days on Entra ID Free, thirty days on P1 and P2.

**How to read the result**
- **Passed:** every category is sent to at least one destination: `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`, `ProvisioningLogs`, `ADFSSignInLogs`, `RiskyUsers`, `UserRiskEvents`, `RiskyServicePrincipals`, `ServicePrincipalRiskEvents`, `NetworkAccessTrafficLogs`, `RemoteNetworkHealthLogs`, `EnrichedOffice365AuditLogs` and `MicrosoftGraphActivityLogs`. These are the categories Microsoft's Zero Trust Assessment asks for (test 21860). Several workspaces are fine.
- **Investigate:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset). Also when a destination cannot be read, for example without access to its subscription, and no other destination proves a gap.
- **Not checked** names every destination that could not be read, with the reason. The result can still be Passed when each category also goes to a destination that exists.
- **Failed:** no Entra diagnostic settings are returned, a category is sent nowhere, or a setting sends logs to a Log Analytics workspace, storage account, event hub or partner solution that no longer exists.

**Needs:** Azure ARM via Read-CAInvArm (Entra diagnostic settings, and each destination they name: a Log Analytics workspace, storage account, event hub or partner solution; Reader on its resource group or subscription). For a partner solution, ARM also reads `/subscriptions/{id}/providers/{namespace}` to find its API version. The Azure context must match `CAInventory.TenantId` (or the Graph tenant when unset). No Log Analytics query.

**Not proven:** that logs really arrive, or how long they are kept (Evidence-06 looks at the workspace). Whether logs really arrive at a destination that exists is not checked. Some categories stay empty without the matching license.

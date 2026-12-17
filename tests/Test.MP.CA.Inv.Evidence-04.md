Checks whether Entra sign-in and audit logs flow to a destination you keep via diagnostic settings: a Log Analytics workspace, a storage account, an event hub or a partner solution. Without that pipeline you're stuck with Graph retention, and that is license-dependent: seven days on Entra ID Free, thirty days on P1 and P2. With a destination of your own you can look back over a much longer window.

**How to read the result**
- **Passed:** every category is sent to at least one destination: `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`, `ProvisioningLogs`, `ADFSSignInLogs`, `RiskyUsers`, `UserRiskEvents`, `RiskyServicePrincipals`, `ServicePrincipalRiskEvents`, `NetworkAccessTrafficLogs`, `RemoteNetworkHealthLogs`, `EnrichedOffice365AuditLogs` and `MicrosoftGraphActivityLogs`. These are the categories Microsoft's Zero Trust Assessment asks for (test 21860). Several workspaces are fine.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset) (Maester reason NotConnectedAzure). Also when a category is only sent to a workspace that could not be read, for example without access to its subscription.
- **Failed:** no Entra diagnostic settings are returned, a category is sent nowhere, or a setting sends logs to a workspace that no longer exists.

**Needs:** Azure ARM via Read-CAInvArm (Entra diagnostic settings and the workspaces they name). The Azure context must match `CAInventory.TenantId` (or the Graph tenant when unset). No Log Analytics query.

**Not proven:** that logs really arrive, or how long they are kept (Evidence-06 looks at the workspace). Storage accounts, event hubs and partner solutions are taken from the setting; whether they still exist is not checked. Some categories stay empty without the matching license.

<!--- Results --->
%TestResult%

A protected action ties an authentication context to a permission, so someone must first satisfy a Conditional Access policy before they can perform the action. Microsoft lists Conditional Access policy management among the supported protected actions: whoever can change CA can turn off every other control, and that permission isn't tied to a role but to whoever holds it through whatever path. The check looks at whether every CA management action that can take an authentication context (create, update, delete) is tied to one.

**Review question:** Do you want to require extra verification before someone changes CA policy?

**How to read the result**
- **Passed:** Every attachable CA-management action has an authentication context.
- **Failed:** At least one attachable CA-management action has no authentication context.
- **Skipped:** No Entra ID P1. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `subscribedSkus` and beta `roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only links are verified; confirm the backing CA policy is enabled, satisfiable and excludes emergency accounts.

<!--- Results --->
%TestResult%

Inventories Terms of Use and authentication contexts, and checks whether CA points to a deleted instance. If the object is missing, the policy does not do what you think it does.

**How to read the result**
- **Passed:** Every Terms of Use and authentication context referenced by any CA policy exists.
- **Skipped:** The policies cannot be read, or a list that a policy refers to cannot be read. A list that no policy uses does not matter, and a reference that is proven to be missing stays Failed.
- **Failed:** At least one CA policy references a Terms of Use agreement or authentication context that is not returned.

**Needs:** Graph `identityGovernance/termsOfUse/agreements`, `identity/conditionalAccess/authenticationContextClassReferences`, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Whether an authentication context is published is shown, not judged. The check also does not show that the policies enforce anything.

## How to fix

The table names the policy and the item that is gone. A deleted item does not come back by creating one with the same name: select the new one in the policy.

- **Terms of Use:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Terms of use**. Create the agreement and select it in the policy under **Grant**, or remove it there.
- **Authentication context:** go to **Entra ID** > **Conditional Access** > **Authentication context**. Create it again and select it in the policy under **Target resources**. Check the places that use it too, such as PIM role settings, protected actions and SharePoint sites.

See [Terms of use](https://learn.microsoft.com/en-us/entra/identity/conditional-access/terms-of-use).

<!--- Results --->
%TestResult%

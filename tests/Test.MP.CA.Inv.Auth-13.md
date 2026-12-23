Checks for each user whether the strongest registered method meets a minimum (config/method-strength-map.json). By default the minimum is Microsoft's built-in Multifactor authentication strength. A user below it has no method that counts toward MFA, and is stopped as soon as a policy requires MFA.

You can ask for more by setting `defaultMinimumWeight` to a number. The order is then SMS and voice, Temporary Access Pass, one-time code, push, phishing-resistant. That order is a choice of this pack, not a classification by Microsoft.

A method the pack does not know never makes a user fail. With the default minimum, the user is fine when Graph says that the user is registered for MFA. Otherwise the user is reported as not recognized.

**How to read the result**
- **Passed:** Every registration row meets the configured method minimum.
- **Failed:** One or more users are below the configured method minimum. The result lists each user with their registered methods.
- **Skipped:** No report rows remain after guest and synchronization-account filtering. Also when data could not be read (or the strength map has no methods). Also when users have only methods that the strength map does not recognize, and nobody is proven to be below the minimum.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups, `users`; the `method-strength-map` config file; optional setting `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. The user account of an agent (`agentUser`) is left out, because it cannot register a method; `Auth-12` names one that holds a directory role.

**Not proven:** Report latency applies, and the method minimum is the one in config/method-strength-map.json.

## How to fix

1. Start with the users in the table who have a role or sign in often.
2. Let them register a method that counts at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo). A registration campaign helps for larger groups, a Temporary Access Pass for people without any method.
3. Disable accounts that nobody uses.
4. **Methods the strength map does not recognize:** look at the user in the Entra admin center, and add the method to `config/method-strength-map.json` or update the pack.

If you set your own minimum in `config/method-strength-map.json` (`defaultMinimumWeight`), check that you meant to set it this high. The default is a method that counts toward MFA.

<!--- Results --->
%TestResult%

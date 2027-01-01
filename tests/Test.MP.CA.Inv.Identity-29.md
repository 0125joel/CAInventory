A service principal, managed identity or agent with a privileged Microsoft Entra role works without a person signing in, and Conditional Access for users does not protect it. When its secret or identity is taken over, the attacker holds the role in your tenant.

**Not proven:** Graph application permissions (an app can be as powerful without a role), Azure roles, roles in other services such as Exchange, who can add a secret to the app, and that the privileged label is in preview.

[Which roles and holders count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-29.md).

## How to fix

Ask the owner what the identity does with the role, give it only what it needs, and remove the role. See [Privileged roles and permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/privileged-roles-permissions).

<!--- Results --->
%TestResult%

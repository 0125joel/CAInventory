Without app protection on iOS and Android, people can open company data in any app on a phone, and copy or save it where the organization has no control. A lost phone or a harmful app can then leak that data.

**Not proven:** that the platform a sign-in reports is the real one (it can be faked), and whether Intune has the app protection policies behind the grant.

[Which policies and users count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-15.md).

## How to fix

Create a policy that requires app protection for all users on iOS and Android, for all resources, without emergency accounts, guests and external users. Check first that the Intune app protection policies reach every user. See [Require app protection policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-approved-app-or-app-protection).

<!--- Results --->
%TestResult%

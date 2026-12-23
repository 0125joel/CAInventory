When Entra trusts MFA from a federation partner, someone else decides whether your MFA requirement is met.

**Not proven:** which `SupportsMfa` value applies when the behavior is not set, because Graph does not return it.

[When a domain passes, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-18.md).

## How to fix

Let Entra ID do its own MFA for the domain, or accept the domain when an MFA provider behind the federation is what you want.

See [Migrate from federation to cloud authentication](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/migrate-from-federation-to-cloud-authentication).

<!--- Results --->
%TestResult%

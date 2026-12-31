Microsoft no longer positions SMS and voice calls as a secure authentication method. This check fails when one of them is on for people and nobody accepted it. It is Review required while the migration from the legacy MFA and SSPR policies is not complete, because Graph does not show those old policies.

**Not proven:** who still uses SMS or voice (see `MP.CA.Inv.Auth-05`), what the old policies allow, and that a telephony provider works.

[What the check reads and how to judge it](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-21.md).

## How to fix

Turn off the SMS or voice method that is on, after people have a passkey. See [Retirement of SMS and voice](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement).

<!--- Results --->
%TestResult%

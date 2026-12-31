# Auth-21: SMS and voice calls are off as authentication methods

**Source:** Zero Trust (ZT 21804) and Microsoft Learn, [Retirement of SMS and voice](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement). Microsoft no longer positions SMS and voice calls as secure. A telephony provider is only for a real regulatory or operational need. Until the migration is complete, a method that is on in an old policy still works ([Methods policy](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-methods-manage)).

**What it reads:** the authentication methods policy, with its two configurations `Sms` and `Voice`, and the migration state of the policy. Auth-01 lists the methods; this check decides whether SMS and voice calls must be off.

**How to read the result**
- **Passed:** SMS and voice calls are both off, or the method that is on is accepted, and the migration from the old policies is complete.
- **Failed:** one of them is on and not accepted, also when it is on for a group only.
- **Investigate:** a state is not known or a configuration is missing, or the migration is not complete. Graph does not show the old MFA and SSPR policies, so a method that is on there still works.

The table shows, per method, the state (On, On accepted, Off, Not known), who it is on for, and the telephony provider. A telephony provider (`telecomProviderSettings`) is shown as Yes, Evaluation only or No. It does not decide the result.

**What counts**
- A method is on when its `state` is `enabled`. Any other value, or a missing configuration, is not known.
- An accepted method is an entry `MP.CA.Inv.Auth-21|Sms=yyyy-MM-dd` (or `Voice`) in `CAInventory.AcceptedFindings`. It is valid for 365 days; an expired entry does not count.
- The migration counts as complete only with `migrationComplete`. A missing state is not complete.

**Needs:** Graph `policies/authenticationMethodsPolicy` (beta). Permission: `Policy.Read.All` (or `Policy.Read.AuthenticationMethod`). No license.

**Not proven:**
- Who still uses SMS or voice. `MP.CA.Inv.Auth-05` shows how many people registered and used each method.
- What the old MFA and SSPR policies allow, until the migration is complete (`MP.CA.Inv.Auth-02`).
- That a telephony provider works or delivers codes.

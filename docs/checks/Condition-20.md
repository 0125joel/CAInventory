# Condition-20: Users cannot create app passwords

Reads whether the MFA service settings allow app passwords. Only users with per-user MFA on Enforced can create them (`MP.CA.Inv.Foundation-04`). An app password skips the MFA prompt and is not revoked when the password is reset. Microsoft Learn, the Zero Trust Assessment and CIS do not ask to turn the option off, so this is a judgement of this pack.

**Review question:** Does an app still need an app password?

**How to read the result**
- **Passed:** the setting does not allow app passwords, or it allows them and a person confirmed in `CAInventory.ManualConfirmations` within 365 days that they are needed (`MP.CA.Inv.Condition-20=yyyy-MM-dd`).
- **Investigate:** the setting allows app passwords, or Microsoft Graph returned a value that the check does not know. Also when the setting could not be read.

Existing app passwords keep working after the option is turned off. An admin can delete them, and blocking legacy authentication stops them for the users that the block covers (`MP.CA.Inv.Condition-10`).

**Needs:** beta `policies/mfaServicePolicy` (not documented by Microsoft); `Policy.Read.All`.

**Not proven:** whether any user has an app password or uses it, and that `Policy.Read.All` alone is enough for this read.

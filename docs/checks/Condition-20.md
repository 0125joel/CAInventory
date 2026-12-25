# Condition-20: Users cannot create app passwords

Reads whether the MFA service settings let users create app passwords. An app password skips the MFA prompt and is not revoked when the password is reset. No framework says to turn the option off, so this is a judgement of this pack.

**Review question:** Does an app still need an app password?

**How to read the result**
- **Passed:** users cannot create app passwords.
- **Skipped:** the setting could not be read.
- **Investigate:** users can create app passwords, or Microsoft Graph returned a value that the check does not know.

Existing app passwords keep working after the option is turned off. Blocking legacy authentication stops them (`MP.CA.Inv.Condition-10`).

**Needs:** beta `policies/mfaServicePolicy` (not documented by Microsoft); `Policy.Read.All`.

**Not proven:** whether any user has an app password or uses it, and that `Policy.Read.All` alone is enough for this read.

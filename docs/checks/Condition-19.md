# Condition-19: No MFA trusted IPs in the service settings

Reads the trusted IPs of the MFA service settings. Microsoft Learn does not recommend them: for Conditional Access, named locations do this work, also for IPv6. Legacy per-user MFA does not look at named locations. Microsoft Graph does not list the MFA trusted IPs under named locations, although "All trusted locations" contains them.

**Review question:** Is each trusted network a named location?

**How to read the result**
- **Passed:** no IP range is set and federated users on the intranet are not skipped.
- **Failed:** at least one IP range is set, or federated users on the intranet skip MFA.
- **Skipped:** a range or the federated option is set in a tenant without Entra ID P1, which the feature needs.
- **Investigate:** Microsoft Graph returned a value that the check does not know. Also when the setting or the license could not be read.

App passwords are judged by `MP.CA.Inv.Condition-20`. The addresses are never shown, only their number.

**Needs:** beta `policies/mfaServicePolicy` (not documented by Microsoft); `Policy.Read.All`, and, when something is set, `subscribedSkus` with `Organization.Read.All`.

**Not proven:** whether a named location replaces each range, and that `Policy.Read.All` alone is enough for this read.

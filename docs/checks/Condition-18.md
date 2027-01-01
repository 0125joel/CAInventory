# Condition-18: Remember MFA on trusted devices is off

Reads the MFA service setting "Allow users to remember multifactor authentication on devices they trust". Microsoft Learn says to disable it before using sign-in frequency and, with Entra ID P1, to use sign-in frequency instead. Turning it off is a recommendation of Microsoft, not a requirement.

**Review question:** Does a sign-in frequency in Conditional Access do what Remember MFA did?

**How to read the result**
- **Passed:** the setting is off.
- **Failed:** the setting is on and the tenant has Entra ID P1. The policies that are on and set a sign-in frequency are listed, because the two clash.
- **Skipped:** the tenant has no Entra ID P1.
- **Investigate:** Microsoft Graph returned a value that the check does not know. Also when the setting or the license could not be read.

**Needs:** beta `policies/mfaServicePolicy` (not documented by Microsoft), `subscribedSkus` and, for the list, `identity/conditionalAccess/policies`; `Policy.Read.All` and `Organization.Read.All`.

**Not proven:** which users have marked a device as trusted, and that `Policy.Read.All` alone is enough for this read. CIS Microsoft Azure Foundations 5.1.3 asks the same only for tenants that cannot use Conditional Access, so it is not mapped.

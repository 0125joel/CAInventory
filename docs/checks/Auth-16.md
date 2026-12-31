# Auth-16: Password protection (banned password list)

Microsoft's global banned password list applies to every tenant and cannot be turned off. What a tenant chooses is the custom list: your own brand, product and location names, which attackers try first and the global list does not know. This check passes when that list is enforced and holds at least one term (CIS Microsoft 365 5.2.3.2). Only the number of terms is shown, not the terms.

**Review question:** Is the banned password list set up the way you want?

**How to read the result**
- **Passed:** Enforce custom list is on and the list holds at least one term.
- **Failed:** No Password Rule Settings exist, Enforce custom list is off, or the list is empty. Only the global list applies then.
- **Investigate:** More than one Password Rule Settings object exists, a value could not be parsed, or the settings could not be read.
- **Skipped:** The tenant has no Entra ID P1 and no working custom list.

**Needs:** Graph beta `settings` (permission `GroupSettings.Read.All` or `Directory.Read.All`; Password Rule Settings template `5cf42378-d67d-4f36-ba46-e8b86229381d`; `EnableBannedPasswordCheck` is the custom list toggle, default true); optional setting `CAInventory.TenantId`. The custom list needs Entra ID P1, which is read from `subscribedSkus` (`Organization.Read.All`). When the license cannot be read, a missing list is still Failed.

**Not proven:** whether the terms are the right ones for your organization. On-premises password protection (the AD DS agent) is not checked.

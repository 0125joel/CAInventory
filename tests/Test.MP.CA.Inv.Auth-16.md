Checks whether the banned password check is enabled. The custom banned password list itself is not read. If the tenant setting itself is missing, Microsoft default values apply; that is not a deliberate choice by the tenant, hence Review required instead of Ready.

**Review question:** Is the banned password list set up the way you want?

**How to read the result**
- **Passed:** Banned password checking is enabled, or no explicit Password Rule Settings exist (Microsoft defaults apply).
- **Investigate:** More than one Password Rule Settings object exists, or a value could not be parsed.
- **Failed:** `EnableBannedPasswordCheck` is false.

**Needs:** Graph beta `settings` (Password Rule Settings template); optional setting `CAInventory.TenantId`.

**Not proven:** Custom-list content is not verified.

<!--- Results --->
%TestResult%

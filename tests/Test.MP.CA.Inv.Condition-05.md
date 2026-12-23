Resilience defaults are on by default on every Conditional Access policy and keep existing sessions working during an outage of the primary authentication service. Microsoft recommends leaving them on. Turning them off on a policy targeted at a group or role reduces resilience for the whole tenant, not just that target audience, and the effect can't be tested in advance: there's no dry run via the Backup Authentication Service. That hits exactly the scenario emergency accounts exist for.

**How to read the result**
- **Passed:** no policy that is on disables resilience defaults. Report-only or off policies that do are listed: they have no effect yet, but turning one on turns off resilience defaults for the tenant.
- **Failed:** at least one policy that is on disables resilience defaults. The table also lists report-only and off policies with the same setting.
- **Skipped:** The policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** outage behavior, which was not tested.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and open each policy in the table.
2. Under **Session**, clear **Disable resilience defaults** and save.

Do this for policies in Report-only or off too, before someone turns them on. If someone chose this on purpose, ask why: during an outage of Microsoft Entra ID, these users cannot get back into sessions they already had.

See [Resilience defaults](https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults).

<!--- Results --->
%TestResult%

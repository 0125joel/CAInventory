Resilience defaults are on by default on every Conditional Access policy and keep existing sessions working during an outage of the primary authentication service. Microsoft recommends leaving them on. Turning them off on a policy targeted at a group or role reduces resilience for the whole tenant, not just that target audience, and the effect can't be tested in advance: there's no dry run via the Backup Authentication Service. That hits exactly the scenario emergency accounts exist for.

**How to read the result**
- **Passed:** no policy, in any state, disables resilience defaults.
- **Failed:** at least one policy that is on disables resilience defaults. The table also lists report-only and off policies with the same setting.
- **Investigate:** only report-only or off policies disable resilience defaults (no effect yet, but turning one on turns off resilience defaults for the tenant).
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** outage behavior, which was not tested.

<!--- Results --->
%TestResult%

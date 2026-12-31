# Condition-05: Resilience defaults stay on

Resilience defaults are on by default on every Conditional Access policy and keep existing sessions working during an outage of the primary authentication service. Microsoft recommends leaving them on. Turning them off on a policy targeted at a group or role reduces resilience for the whole tenant, not just that target audience, and the effect can't be tested in advance: there's no dry run via the Backup Authentication Service. That hits exactly the scenario emergency accounts exist for.

**How to read the result**
- **Passed:** no policy that is on and can apply disables resilience defaults. Policies that do but are report-only, off or without effect are listed, with the reason.
- **Failed:** at least one policy that is on and can apply disables resilience defaults. The table shows for every policy with the setting whether it counts.
- **Investigate:** The policies could not be read. Also when a policy names single users, those users could not be read, and no other policy already decides. The same when such a policy leaves out all accounts of agents, and which accounts belong to agents could not be read.

**A policy without effect** does not count:
- one with None as target resource, or one that names no user, for example None or only a user that it also excludes, by name or by guest type;
- one for only external users, chosen by guest type or by name, or only workload identities. The backup service does not serve [guest users](https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults) or [service principals](https://learn.microsoft.com/en-us/entra/architecture/backup-authentication-system). A local guest does count.

A policy that includes a group or role always counts, also when it excludes the same group. During an outage Microsoft Entra ID cannot read who is in a group or role, so such a policy then also stops people outside it ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/resilience-defaults)).

**Needs:** Graph `identity/conditionalAccess/policies` (`Policy.Read.All`). `users` (`User.Read.All`) only when a policy that is on turns the defaults off for users by name, with the accounts of agents (`agentUser`) when it leaves all of those out; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** outage behavior, which was not tested.

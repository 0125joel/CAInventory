# Condition-01: Named locations

Checks that at least one named location with IP ranges is marked as trusted. Microsoft Learn (Network assignment): sign-ins from trusted named locations improve the risk calculation of Microsoft Entra ID Protection, also without a policy. Microsoft's Zero Trust Assessment (test 21865) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.2.2.14) ask for a trusted location.

**Review question:** Do these named locations still match where people actually work?

**How to read the result**
- **Passed:** at least one named location with IP ranges is marked as trusted. The summary gives the count, for example 1 of 2. The table lists every named location with the policies that use it. A trusted location that no policy uses is not a gap: its row says 'No policy; ID Protection uses it as a trusted location', and the fact 'Trusted locations' says how many there are.
- **Failed:** no named location with IP ranges is marked as trusted. This includes a tenant with no named location at all. A list of countries does not count.
- **Investigate:** the named locations or policies could not be read.

The compliant network location (`All Compliant Network locations`) is left out of the verdict: Global Secure Access creates it when signaling is turned on, and it cannot be deleted on its own. When no policy uses it, the fact 'Compliant network' says so; Condition-12 covers it.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** whether a trusted location is marked trusted for a good reason, and whether its addresses are still the ones of a network that you manage. The check does not read who uses a location beyond the policies in the table.

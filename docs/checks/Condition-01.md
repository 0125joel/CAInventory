# Condition-01: Named locations

Inventories the named locations (IP ranges, countries), whether they are trusted, and whether they're referenced from CA. A named location that no CA policy points to is dead configuration: clean it up or actually put it to use. A trusted IP location is never a gap. Microsoft Learn (Network assignment): sign-ins from trusted named locations improve the risk calculation of Microsoft Entra ID Protection, also without a policy. Microsoft's Zero Trust Assessment (test 21865) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.2.2.14) ask for a trusted location.

**Review question:** Do these named locations still match where people actually work?

**How to read the result**
- **Passed:** every named location that is not a trusted IP location is referenced in a policy's include or exclude locations (`All` does not count). A policy that includes or excludes `AllTrusted` counts as a user of every trusted IP location, and is named in 'Used by' of those locations. A trusted IP location that no policy uses is not a gap: its row says 'No policy; ID Protection uses it as a trusted location', and the fact 'Trusted locations' says how many there are.
- **Failed:** at least one untrusted IP, country or other named location is not referenced by any policy. The table lists only those locations.
- **Skipped:** no named locations exist. Also when the named locations or policies could not be read. A skip with nothing in the tenant to judge is marked Nothing to judge (V7, 26 December 2026), so a rollout wave does not wait for it.

The compliant network location (`All Compliant Network locations`) is left out: Global Secure Access creates it when signaling is turned on, and it cannot be deleted on its own. When no policy uses it, the fact 'Compliant network' says so; Condition-12 covers it.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** policies in any state count as references, so a location used only by a disabled policy still passes. Whether a trusted location is marked trusted for a good reason is not checked. Whether the tenant has a trusted location at all is not judged.

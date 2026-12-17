Inventories the named locations (IP ranges, countries), whether they are trusted, and whether they're referenced from CA. A named location that no CA policy points to is dead configuration: clean it up or actually put it to use. An unused trusted location is a risk if it later gets linked by accident.

**Review question:** Do these named locations still match where people actually work?

**How to read the result**
- **Passed:** every named location is referenced in a policy's include or exclude locations (`All` and `AllTrusted` do not count).
- **Failed:** at least one named location is not referenced by any policy.

The compliant network location (`All Compliant Network locations`) is left out: Global Secure Access creates it when signaling is turned on, and it cannot be deleted on its own. When no policy uses it, the summary says so; Condition-12 covers it.
- **Skipped:** no named locations exist. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** policies in any state count as references, so a location used only by a disabled policy still passes.

<!--- Results --->
%TestResult%

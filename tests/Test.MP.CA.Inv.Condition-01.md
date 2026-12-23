Inventories the named locations (IP ranges, countries), whether they are trusted, and whether they're referenced from CA. A named location that no CA policy points to is dead configuration: clean it up or actually put it to use. A trusted IP location is never a gap. Microsoft Learn (Network assignment): sign-ins from trusted named locations improve the risk calculation of Microsoft Entra ID Protection, also without a policy. Microsoft's Zero Trust Assessment (test 21865) and CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.2.2.14) ask for a trusted location.

**Review question:** Do these named locations still match where people actually work?

**How to read the result**
- **Passed:** every named location that is not a trusted IP location is referenced in a policy's include or exclude locations (`All` does not count). A policy that includes or excludes `AllTrusted` counts as a user of every trusted IP location, and is named in 'Used by' of those locations. A trusted IP location that no policy uses is not a gap: its row says 'No policy; ID Protection uses it as a trusted location', and the summary says how many there are.
- **Failed:** at least one untrusted IP, country or other named location is not referenced by any policy. The table lists only those locations.

The compliant network location (`All Compliant Network locations`) is left out: Global Secure Access creates it when signaling is turned on, and it cannot be deleted on its own. When no policy uses it, the summary says so; Condition-12 covers it.
- **Skipped:** no named locations exist. Also when the named locations or policies could not be read.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** policies in any state count as references, so a location used only by a disabled policy still passes. Whether a trusted location is marked trusted for a good reason is not checked. Whether the tenant has a trusted location at all is not judged.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Named locations**.
2. Find out for each location in the table what it was meant for.
   - **Still needed:** use it in the policy it was made for.
   - **An office or network of your own:** mark the IP range as trusted, if you really manage that network. A trusted location also helps ID Protection, so it does not need a policy.
   - **No longer needed:** delete it.

See [Network assignment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network).

<!--- Results --->
%TestResult%

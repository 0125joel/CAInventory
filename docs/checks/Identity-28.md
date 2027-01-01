# Identity-28: Own apps with a credential work only from known networks

Checks whether the enabled apps of this tenant that hold a valid secret or certificate can sign in from any network. An app is limited when a policy for workload identities that is on blocks it outside the IP ranges of a named location, for all resources (Learn, [Workload identities](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)). Which apps matter is a human decision: Microsoft asks it for crown-jewel apps (Learn, [Secure app identities](https://learn.microsoft.com/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities)), and Zero Trust asks it for all apps (ZT 21884).

**Review question:** Which of these apps matter, and from which addresses do they really sign in? Are the apps that do not matter accepted on purpose?

**How to read the result**
- **Passed:** No such app exists, or each one is limited to known networks, or a person accepted it in `CAInventory.AcceptedFindings`. Accepted apps stay in the table and are marked.
- **Failed:** At least one such app exists, and none is limited to known networks and none is accepted.
- **Investigate:** Some apps are open or undecided, so a person must decide which ones matter (`x of y apps ... can sign in from any network`). An undecided app is counted apart. Also when a read failed, and when a policy depends on a location that is not in the list or on a filter of service principals, which this check cannot match to an app.
- **Skipped:** The tenant has no Workload Identities Premium license (`AAD_WRKLDID_P1` or `AAD_WRKLDID_P2`).

**What counts**
- Service principals that are enabled, of type application, owned by this tenant and with `signInAudience` AzureADMyOrg, that hold at least one secret or certificate that is still valid. A credential without an end date counts. The credential can be on the service principal or on its application (matched by app id).
- A policy for service principals (`conditions.clientApplications`) that is on, blocks, applies to all resources with no app left out, is not only an authentication context, and narrows nothing but its locations.
- Its locations: all locations are included, and each excluded location is a named location with IP ranges, or all trusted locations. A country location that is excluded is no known network, so the policy does not count. A policy for only chosen locations does not count. A policy without a location condition always blocks, so it counts.
- An own app without a `signInAudience` in Graph is undecided when no policy covers it. A multi-tenant app is not judged and is counted under **Not judged**.
- An app is covered when a counting policy names it, or all owned service principals. A policy with a filter on service principals cannot be matched to an app here, so an app that only such a policy covers stays undecided, unless the filter's exclusions leave it out.
- An app is accepted with `MP.CA.Inv.Identity-28|<app id>=yyyy-MM-dd` in `CAInventory.AcceptedFindings`. The entry is valid for 365 days, and its app id is shown as Accepted.

**Needs:** Graph `identity/conditionalAccess/policies` (beta), `identity/conditionalAccess/namedLocations` (beta), `servicePrincipals` (v1.0, with `signInAudience`, `appOwnerOrganizationId`, the credentials), `applications` (v1.0, the credentials), `organization` (the tenant id), and `subscribedSkus` for the license. Permissions: Policy.Read.All, Application.Read.All, Organization.Read.All. Credential secrets, hints and keys are never shown: the table and the raw data show only the kind, the place and the end date.

**Not proven:**
- Whether the IP ranges of a named location are really yours, and whether the addresses an app uses are in them.
- Multi-tenant apps, apps of other organizations and managed identities: these policies do not reach them.
- Apps that sign in with a federated credential only.
- Whether an accepted app really matters less.

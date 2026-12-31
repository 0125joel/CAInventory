# Identity-27: Own apps are blocked at high risk

Checks whether every enabled single-tenant app of this tenant is covered by a Conditional Access policy that is on, blocks at service principal risk High, and applies to all resources ([Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity), [Secure app identities](https://learn.microsoft.com/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities)). Zero Trust test 21883 accepts any block for service principals; this check asks for the high-risk block that Microsoft recommends.

Identity-18 shows which apps have a risk now. This check asks whether a risky app is stopped at all.

**Which apps:** enabled apps (service principal type Application) whose owner is this tenant and whose sign-in audience is this tenant only (`AzureADMyOrg`). Conditional Access covers only these. An own app with another audience is not judged and is counted under **Not judged**. An own app with an empty sign-in audience is unknown: it is Investigate unless it is covered.

**How to read the result**
- **Passed:** Every own app is covered, or there is no own app. The summary says which case it is.
- **Failed:** At least one own app is not covered by a policy that is on and blocks at high risk. The summary names how many. The policy table shows why each policy does not count, and the How to fix tab names a report-only or off policy that would count once it is on.
- **Investigate:** Nothing is proven missing, but a policy holds a service principal filter that this check cannot match to an app, or an own app has no sign-in audience. Also when the policies, the service principals or the tenant id could not be read.
- **Skipped:** The tenant does not have Microsoft Entra Workload ID (`AAD_WRKLDID_P1` or `AAD_WRKLDID_P2`).

**What counts**
- The policy is on, and it blocks.
- It is for service principals: it names them, or it holds a service principal filter.
- It applies to all resources, with no app left out by name or by filter.
- Service principal risk is High, or no risk level is set (then it blocks always). Low or medium only does not count. A list such as `low,high` counts.
- It has no other condition that narrows it, such as a location, a device or a client app condition. It is not a policy for an authentication context only.
- A policy with a service principal filter is counted as **Depends on the filter**. Whether such a policy covers an app is not known here, so that app is Investigate. An app excluded by name is not covered.
- An app named in `includeServicePrincipals` is covered when the policy counts. `ServicePrincipalsInMyTenant` covers every judged app. An app named in `excludeServicePrincipals` is not covered.

**Needs:** Microsoft Entra Workload ID. Graph `identity/conditionalAccess/policies` (beta, permission `Policy.Read.All`), `servicePrincipals` (`Application.Read.All`) and `organization` (`Organization.Read.All`) for the tenant id. The license is read from `subscribedSkus`.

**Not proven:**
- Multi-tenant apps, apps of other organizations and managed identities: these policies do not reach them.
- Whether Microsoft detects the risk in time, and whether the risk level is right for the app.
- Agents: their identities are not judged here.
- Whether the service principal sign-ins show that a block breaks a process. Test that in report-only first.

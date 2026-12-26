# Condition-06: Continuous Access Evaluation is not turned off

Continuous Access Evaluation revokes a session almost immediately when an account is disabled, the password changes, or risk rises; without CAE a token stays valid until it expires. It's on by default, so a policy that sets it to disabled is a deliberate weakening that deserves a reason.

When a policy enables strict location enforcement, all traffic must come from known, owned egress addresses recorded as a named location; with shared or undeterminable egress you instead lock out trusted users. This setting only exists in the beta version of Graph.

**How to read the result**
- **Passed:** No policy that is on changes the CAE mode, so CAE runs with standard location enforcement (the default), or a policy that is on enforces strict location (`strictLocation` or `strictEnforcement`). Strict location needs dedicated, known egress IP addresses in IP-based named locations and a test on a small group first; the result says so. Policies in report-only or off that set a mode are listed.
- **Failed:** A policy that is on turns CAE off (`disabled`) for all resources, without conditions. With other resources or with conditions Disable does not work (Microsoft Learn), and the policy does not count.
- **Investigate:** A policy that is on uses a mode this check does not recognize and no policy turns CAE off.
- **Skipped:** The policies could not be read.

**Needs:** Graph `identity/conditionalAccess/policies` (beta); `CAInventory.TenantId` (optional, checked against the connected tenant).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. A policy with None as target resource does not count either.

When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped. Whether a group in the policy is empty is not judged here.

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). A policy that targets only accounts of agents does count here, because it changes Continuous Access Evaluation for them.

**Not proven:** whether your egress IP addresses are really dedicated and all in named locations. Policies in report-only or off are listed but never need a decision. A policy for only guests is treated as any other policy, although Microsoft only supports Disable for all users.

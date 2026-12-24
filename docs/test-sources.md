# Test sources

This page lists every check with its purpose and the source that decides its verdict. Use it to see why a check passes or fails, and which norm to check when you disagree with it.

## How a source is chosen

For each check the sources are read in this order:

1. **Microsoft best practice**: Microsoft Learn, Conditional Access templates and deployment guides.
2. **Zero Trust**: the Zero Trust Assessment test that covers the same point (the test ID is given as `ZT <id>`).
3. **CIS**: CIS Microsoft 365 Foundations Benchmark v7.0.0. CIS decides only when the first two give no clear answer.

Maester's own tests (`MT.<id>`) are a further reference. They are compared with our check, but do not decide it.

## Roles in a policy

This rule holds for every check that reads which users a policy includes or excludes.

- **Purpose:** a check counts a user as covered or excluded only when Conditional Access really applies the policy that way.
- **Source:** Microsoft Learn, [Users, groups, agents, and workload identities](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-users-groups): only built-in directory roles are supported. Custom roles and roles on an administrative unit or an object are not.
- **Proof:** Graph `isBuiltIn` of the role definition, and the active role assignments on the whole tenant. Which built-in roles exist is not guessed from a name.
- **Result:** a custom role, or a role that no longer exists, includes and excludes nobody. A role assignment on a smaller scope does not bring its holder under the policy. When a definition that decides the result cannot be read, the check is Skipped; a gap that is proven without it stays Failed.
- **Other checks:** all these checks share one rule, so they agree with each other. `Identity-11` uses it to test whether a policy applies to every user who is eligible for a role.

## The order in which a policy is read

This rule holds for every check. A control is the last step of a policy, not the first: state, who, where (apps, a user action or an authentication context), when (the conditions), and only then what it asks (`CONTRIBUTING.md`).

- **Purpose:** a check never says that a policy stops someone at a moment when the policy does not apply.
- **Source:** Microsoft Learn, [Target resources](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#authentication-context) and the [developer guide to authentication context](https://learn.microsoft.com/entra/identity-platform/developer-guide-conditional-access-authentication-context): an app or action asks for the context, and when no policy applies to it, the context is granted.
- **Result:** a policy for only an authentication context does not count in `Device-04`, `Device-09`, `Device-11`, `Identity-03`, `Identity-04`, `Identity-20` and `Identity-24`. The coverage checks already left it out, because it is not for all resources. `Identity-11`, `Identity-13` and `Foundation-15` judge the context itself.
- **None as target:** such a policy applies to no sign-in, so it stops nobody and turns nothing off. It does not count in any check that asks whether a policy reaches someone.
- **Applications left out with a filter:** Microsoft Learn, [Filter for applications](https://learn.microsoft.com/entra/identity/conditional-access/concept-filter-for-applications): the filter matches the custom security attributes of an app when someone signs in. The pack does not read those attributes, because that needs another permission. So a policy with such a filter does not count as a policy for all resources (`Auth-19`, `Condition-10`, `Identity-21`, `Identity-23`). A check for a few named apps is Investigate when the result depends on such a filter, in exclude or in include mode (`Condition-04`, `Condition-14`, `Foundation-16`, `Foundation-17`).
- **Conditions:** a policy with a condition, a user action or chosen apps still counts in these checks, because people cannot meet it there. The result says that it applies only there. `Device-09` and `Device-11` leave out a policy that does not reach iOS or Android, because they read only app protection for those platforms.
- **Asks:** with "Require one of the selected controls", another control meets the grant: a built-in control, an authentication strength, terms of use or a custom control ([grant controls](https://learn.microsoft.com/graph/api/resources/conditionalaccessgrantcontrols)). Such a policy does not count in `Device-04`, `Device-09`, `Device-11`, `Identity-20` and `Identity-24`. Only an approved client app next to app protection still counts in `Device-11` and `Identity-24`.
- **Limit:** whether people can meet such a policy at the step that asks for it is not judged.

## A choice between controls

This rule holds for the checks that ask whether a policy requires MFA or an authentication strength: `Auth-19`, `Condition-14`, `Device-07`, `Evidence-09`, `Foundation-09`, `Foundation-12`, `Foundation-16`, `Foundation-17`, `Identity-11`, `Identity-13`, `Identity-21`, `Identity-22` and `Identity-23`.

- **Purpose:** a policy counts as requiring MFA only when nobody can meet it without MFA.
- **Source:** Microsoft Learn, [Grant controls](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-grant): with "Require one of the selected controls", one control is enough. [Custom controls](https://learn.microsoft.com/entra/identity/conditional-access/controls) cannot be used to satisfy an MFA claim, and do not work for Intune enrollment, PIM or joining a device.
- **Proof:** the operator and every control in `grantControls` of the policy: built-in controls, the strength, terms of use and custom controls.
- **Result:** with the operator OR, any other control next to MFA is a way around it, so the policy does not count. That includes a control that Graph does not name, a kind of control that Microsoft adds later, and an operator that is not known. With AND the policy counts. One shared rule decides this for every check, also for a managed device and app protection.
- **A strength of one factor:** Microsoft Graph gives the field `requirementsSatisfied` of a [strength](https://learn.microsoft.com/graph/api/resources/authenticationstrengthpolicy): `mfa`, or `none` when the strength does not grant the MFA claim. Only `mfa`, or a policy without that field, counts as MFA.

## A policy that applies to nobody

This rule holds for the checks that say what a policy as a whole does for users: `Condition-04`, `Condition-06`, `Device-03`, `Device-04`, `Device-09`, `Device-11`, `Foundation-12` and `Identity-11`.

- **Purpose:** a policy that applies to nobody protects nobody and blocks nobody, so it never decides a result.
- **Source:** Microsoft Learn, [Users, groups, agents, and workload identities](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-users-groups): None means that no users are selected, and "the exclude action overrides the include action in a policy". Zero Trust Assessment test 21941 does not count a policy with None either.
- **Accounts of agents:** Microsoft Learn, [Conditional Access for agents](https://learn.microsoft.com/entra/identity/conditional-access/agent-id#boundaries-and-limitations): a policy for users does not apply to the user account of an agent, and a policy for agent identities does not either. Graph names these accounts as `AllAgentIdUsers` in the user conditions, or in `conditions.agents` (beta). `Condition-04`, `Device-09`, `Device-11` and `Identity-11` are about people, so a policy for such accounts only does not count there. `Device-03` and `Device-04` judge it for Windows only, where Learn says an agent can use a compliant device.
- **Proof:** the users, groups, roles and guest types in the policy itself. A policy applies to nobody when everything it includes is None, a custom or deleted role, or something that it also excludes. Role definitions are read only when they decide this.
- **Result:** the policy is left out. When a role definition that decides this or the list of agent accounts cannot be read, or Graph does not return whom the policy is for, the check is Skipped. The same goes when only an agent account named under the users decides: Learn says a choice of users does not apply to it, and Graph does not document how it returns a choice of single agents. An agent identity can be a blueprint that stands for other agents, so `Foundation-12` does not decide between two different ones. The check is Skipped in these cases, unless another policy proves a gap.
- **Limit:** whether a group in the policy is empty, or whether other exclusions together remove every user, is not judged here. The coverage checks and `Device-11` judge that per user.
- **Not for these checks:** `Condition-08`, `Identity-06`, `Identity-08` and `Identity-10` judge a setting or a group that an enabled policy uses, whoever the policy applies to: the groups and the approved client app control need attention anyway. `Condition-05` follows its own rule. Learn says that turning off resilience defaults in a policy for a group or role reduces the resilience of all users, because membership cannot be evaluated during an outage, so such a policy counts whoever is in the group or role.

## A policy with a condition

- **Purpose:** a policy protects a user only partly when it applies to some sign-ins and not to others.
- **Source:** Microsoft Learn, [Conditional Access: Conditions](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-conditions) and [Secure assistive agents](https://learn.microsoft.com/entra/identity/conditional-access/policy-assistive-agents): a policy applies only when all its conditions are met. A policy for users can be limited to access through an assistive agent, and a policy for accounts of agents to agents on an endpoint.
- **Proof:** the conditions of the policy. A condition that this pack does not know counts as a limit too, and the result names it.
- **Result:** the policy does not count as coverage, except for the condition that a check is about. `Condition-04` allows the platform, client app and device filter conditions that Microsoft's deployment guide uses. `Identity-11` also works out whether several policies cover every activation together, such as MFA from trusted locations and a block from all others.

## Basis

| Basis | Meaning |
|---|---|
| Not a check | A report page. It has no verdict and no CheckId. |
| Norm | A published source decides the verdict. The Source column names it. |
| Own rule | No published source gives the verdict. The rule is ours and is stated in the check text. |
| Inventory | The check records facts for context. It gives no verdict: the result is Skipped with the reason "Inventory, not a control.", and the facts stay in its table. It does not count toward the pass rate. |
| Judgement | A person decides. The check says so, and the result can be accepted with `CAInventory.AcceptedFindings` where that applies. |
| Open | Not settled yet. The check is kept as it is until the question is answered. |

Sources were read on 2026-12-17 and again on 2026-12-19 and 2026-12-22 for the checks decided on those days. Decisions after 2026-12-17 are included. The page of the check in `docs/checks/<ID>.md` gives the detailed wording and the "Not proven" part of each check. This page is a summary and does not replace that text.

## Foundation

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Foundation-01 | Checks that the tenant holds the licenses the planned controls need. | Norm | Learn, licenses | |
| Foundation-02 | Records the tenant and its verified domains as context. | Inventory | none | |
| Foundation-03 | Checks that security defaults are off, because Conditional Access cannot be used with them. | Norm | Learn, security defaults must be off for Conditional Access | Passed does not show that the tenant is protected; other checks do. |
| Foundation-04 | Checks whether legacy per-user MFA is still enabled. | Norm | Learn, turn off per-user MFA and use Conditional Access | |
| Foundation-05 | Finds Conditional Access policies that point to a group that no longer exists. | Own rule | Dead reference, our consistency rule. MT.1038 and MT.1066 cover related cases. | Microsoft gives no line for this. |
| Foundation-06 | Records whether each policy is on, report-only or off. | Own rule | Decision of 2026-12-18: a target set is judged on its design, and it fails while its policies are not On. Decision of 2026-12-19: without a target set the check is an inventory. | Report-only enforces nothing. Without a target set the result is Skipped with the reason "Inventory, not a control." |
| Foundation-07 | Flags an enabled policy for everyone with no exclusion, which can lock out emergency accounts. | Norm | Learn, exclude emergency accounts. MT.1005. | |
| Foundation-09 | Checks that every enabled user must do MFA through a policy that matches the Microsoft template "Require MFA for all users". | Norm | Learn template "Require MFA for all users"; CIS 5.2.2.2 | |
| Foundation-10 | Flags Microsoft-managed policies that switch on by themselves after 30 days, and checks that emergency accounts are excluded from them. | Norm | Learn, Microsoft-managed policies: on after no less than 30 days, exclude emergency accounts; "Microsoft-managed policy names start with Microsoft-managed:" and they cannot be renamed | Graph has no property that proves the origin of a policy, so the check finds them by the name prefix. A policy of your own with that prefix is counted too (Not proven). Decision of 2026-12-19. |
| Foundation-11 | Checks that the tenant stays under the limit of 240 Conditional Access policies. | Norm | Learn, limit of 240 policies in any state | Report-only and disabled policies count too. |
| Foundation-12 | Lists the applications excluded from a policy, by name. | Norm | Learn baseline (no app exclusions); CIS 5.2.2.2. ZT 35001 asks to exclude Azure Rights Management Services; the check does not follow that. | Failed when an excluded app is not covered elsewhere. Another enabled policy that is a complete baseline for the same users covers it. Decision of 2026-12-18. |
| Foundation-13 | Counts the service principals and app registrations as context. | Inventory | none | |
| Foundation-14 | Checks that each application excluded from a policy has an owner. | Norm | Learn, application ownership: at least two owners where possible | Zero owners fail. Learn asks for two where possible, so we are less strict than Learn here. |
| Foundation-15 | Checks that Conditional Access does not point to a deleted Terms of Use or authentication context. | Own rule | Dead reference, our consistency rule | |
| Foundation-16 | Checks that every enabled user does MFA for the Windows Azure Service Management API (Azure portal, Entra admin center). | Norm | Learn templates. ZT and CIS numbers are not given: not verified in the repo. | |
| Foundation-17 | Checks that every admin with one of the 14 admin roles does MFA for the Microsoft Admin Portals. | Norm | Learn templates. ZT and CIS numbers are not given: not verified in the repo. | |

## Identity

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Identity-01 | Counts members, guests, synced and cloud-only accounts, and groups. | Inventory | none | Agents are counted apart, in Agent-01. |
| Identity-02 | Lists accounts whose name looks like a service, shared or test account. | Judgement | Human judgement. The name is a heuristic. | A name never proves that there is no such account: no hit is Investigate. Passed only after a person confirms or accepts. Agents are counted apart, in Agent-01. |
| Identity-03 | Checks that every member in an enabled "All users" policy is MFA-capable. | Norm | CIS 5.2.3.4, which counts every member. Learn gives no line. | Decision of 2026-12-17. Dormant accounts count too. |
| Identity-04 | Checks that service-like accounts in an "All users" policy can do MFA. | Judgement | Human judgement. The name is a heuristic. | No hit is Investigate, because a name proves no absence. Passed only after a person confirms or accepts. |
| Identity-05 | Checks that the directory synchronization account is excluded from user policies. | Norm | Learn templates exclude the Directory Synchronization Accounts role. MT.1020. | Application identities are outside user policies. |
| Identity-06 | Flags an exclusion group without enough owners. | Norm | Learn, at least two owners; Graph: owners are not available for groups synchronized from on premises or created in Exchange | Fewer than two owners is Failed (decision of 2026-12-19, follows Learn). A group whose owners Graph does not return makes the check Skipped, unless a measured group already fails. |
| Identity-07 | Flags a dynamic group whose membership processing is paused or failed. | Norm | Learn, processing error: membership is not updated. MT.1265 reads the status. | A used group without a read last status (Succeeded or Failed) is Skipped, never Passed. |
| Identity-08 | Checks that a group used in a policy is role-assignable or in a restricted management administrative unit. | Own rule | No Learn line for groups in policies. CIS 1.1.2 for the emergency group. MT.1035 is a reference for all groups, not a decision. ZT 21832 is not built. | A restricted unit blocks access reviews and PIM for its groups (see below). |
| Identity-09 | Counts the Global Administrators and checks that there are two to four. | Norm | Learn: fewer than five, and two emergency accounts with the role; CIS 1.1.3: two to four | One Global Administrator is Failed too. A principal whose type is not read counts as not read: below five users that is Skipped. |
| Identity-10 | Flags an admin role holder who is in a group excluded from Conditional Access. | Own rule | Our rule: only emergency accounts and the sync account belong in an exclusion. | |
| Identity-11 | Checks that the PIM activation rule for each phishing-resistant admin role requires MFA, or an authentication context that a policy enforces for every eligible user, and a justification, and approval for Global Administrator. | Norm | Learn, configure Microsoft Entra role settings in PIM (the policy must include all or the eligible users, not the role); PIM deployment plan (example approval for Global Administrator); ZT 21817; CIS 5.3.4 | Failed without approval or approver. Decision of 2026-12-17. Whether PIM requires MFA is read from the PIM rules, and whom the policy reaches from the eligible assignments; no log is needed. A configured emergency account that the policy leaves out still counts, with its own advice: Learn, manage emergency access accounts (Global Administrator permanently active); that it needs no other eligible role is our own conclusion. |
| Identity-12 | Checks that recurring access reviews cover the privileged roles. | Norm | Learn, PIM access reviews: review regularly, a review occurs once by default; CIS 5.3.3 (read through Maester): six roles, at least monthly | Decision of 2026-12-19: the six CIS roles, each at least monthly, with no end date. A one-time or ended review does not count. A recurring series that has not started yet is Passed. ZT 21855 is not built. Needs Entra ID Governance P2. |
| Identity-13 | Checks that changing Conditional Access policies needs extra verification, through a protected action with a working policy behind it. | Norm | ZT 21964; Learn, protected actions (passwordless or phishing-resistant MFA); Learn calls it an extra layer, not a must | The three policy actions and the three that change the authentication context are judged, and the policy must cover everyone who can perform them. An authentication context without an enabled policy, or with a policy that asks for nothing stronger, is Failed. A sign-in frequency counts when it is shorter than the 90 days that Microsoft Entra ID uses by default (Learn, session lifetime). ZT 21964 looks at phishing-resistant only; Learn also names passwordless and goes first. Decision of 2026-12-22. |
| Identity-14 | Checks whether the tenant trusts MFA or device compliance from partner tenants. | Judgement | Human judgement, can be accepted. | |
| Identity-15 | Inventories cross-tenant settings, external identity providers and guests. | Inventory | none | When the identity providers cannot be read, the other facts are still shown with the reason. |
| Identity-16 | Checks that the guest role is Restricted. | Norm | ZT 21792 (Restricted); CIS 5.1.6.2 also accepts Limited | Zero Trust comes first, so Limited fails. |
| Identity-17 | Counts non-human identities and shows which ones Conditional Access can reach. | Inventory | none | Agents are counted apart, in Agent-01. |
| Identity-18 | Checks for workload identities with active risk. | Norm | ZT 21862 | Needs a Workload Identities Premium license. |
| Identity-19 | Checks that only the emergency accounts hold a permanent Global Administrator assignment. | Norm | Learn, PIM deployment plan: zero permanent assignments outside emergency accounts; Learn: a Global Administrator cannot remove their own assignment; ZT 21815; CIS 5.3.1 | Failed when a user outside the emergency accounts is permanent. Decision of 2026-12-17. Active and eligible assignments are read; none read at all is Skipped, because a tenant always has one. |
| Identity-20 | Checks that a compliant-device requirement does not apply to guests from a tenant you do not trust. | Norm | Learn: no managed device policy for external users unless you trust their home tenant | External users (B2B collaboration guests and members, as Learn defines them) count through every route: all users, guest types, groups, roles and direct assignment. Membership or guest type that cannot be read is Skipped. App protection and approved app for external users are checked by Identity-24. |
| Identity-21 | Checks that B2B guests and other external users have to do MFA through an enabled policy. | Norm | Learn, MFA grant control for guests. ZT 21851 is not built. | |
| Identity-22 | Checks that every enabled user is covered by a policy for registering security information. | Norm | ZT 21806; Learn, policy for security info registration: include any location, exclude all trusted locations | Learn asks for MFA. A block and a managed device count too (own rule), also as a choice between them. Policies for different locations count together when no untrusted location is left open for the user (own rule). |
| Identity-23 | Checks that external users with an Entra account use an MFA strength without SMS or voice. | Norm | Learn | Stricter than Learn: Learn recommends the built-in MFA strength, but the check asks for a strength without SMS or voice. |
| Identity-24 | Checks that no enabled policy requires an approved client app or app protection from external users. | Norm | Learn, Authentication and Conditional Access for External ID: these grant controls are not supported for B2B users | External users count through every route, as in Identity-20. Membership or guest type that cannot be read is Skipped. |
| Identity-25 | Checks that no guest holds a privileged Microsoft Entra role. | Norm | ZT 22128, also on Learn (Configure Microsoft Entra for Zero Trust): "Guests are not assigned high privileged directory roles" | Privileged is the label Microsoft gives the role (`isPrivileged`, Graph beta), custom roles included. Active, eligible and group assignments count. ZT 22128 looks at user type Guest, so an external member is listed and does not fail. No CIS or MCSB control: MCSB PA-1 does not name guests. ATT&CK T1078.004 through its mitigation M1026, reviewing who holds privileged cloud roles. Decision of 2026-12-22. |
| Identity-26 | Checks that every enabled guest has to sign in again within 24 hours. | Norm | ZT 21824 | The 24 hours come from the code of that test; Learn gives no number for guests. An app that a policy excludes must be covered by another policy, except the ones Learn recommends to exclude (Subscription Activation, Defender for mobile and, for guests, Entitlement Management). Other apps can be accepted for a year (own rule, as CIS 5.2.2.9 does for managed devices). An interval the check does not know is Investigate when the result depends on it. Decision of 2026-12-22. |
| Identity-27 | Checks that every single-tenant app registered in this tenant is blocked at high service principal risk. | Norm | Learn, secure app identities: block high-risk workload identities; ZT 21883 | The code of ZT 21883 does not check the risk level; this check does. Needs a Workload Identities Premium license. Decision of 2026-12-22. |
| Identity-28 | Shows which apps with a secret or certificate can sign in from any network. | Judgement | Learn asks this for crown-jewel apps only; ZT 21884 asks it for all | Which apps matter is a human decision: some apps open is Investigate, no app restricted is Failed. Decision of 2026-12-22. |
| Identity-29 | Checks that no app, managed identity or agent holds a privileged Microsoft Entra role. | Norm | ZT 21836 | Privileged is the label Microsoft gives the role (`isPrivileged`, Graph beta), as in Identity-25. Decision of 2026-12-22. |

## Auth

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Auth-01 | Records per authentication method whether it is on or off, and who it targets. | Inventory | none | |
| Auth-02 | Checks that the tenant migrated from the legacy MFA and SSPR policy to the authentication methods policy. | Norm | Learn, policyMigrationState; ZT 21803 | ZT passes an empty state. We show Skipped, because Learn does not describe an empty state. |
| Auth-03 | Checks that a Temporary Access Pass targets all users and is single use. | Norm | ZT 21845 (all users and a policy on security info registration); ZT 21846 (one-time use) | Failed when not all users are targeted or a code works more than once. Learn explains the method but gives no line. Policy coverage is Identity-22. |
| Auth-04 | Lists the authentication strength policies and their allowed combinations. | Inventory | none | |
| Auth-05 | Combines allowed, registered, eligible and used per method. | Inventory | none | Periods the workspace missed are read from Graph where Graph still keeps them, and named. |
| Auth-06 | Flags a method that is on and registered but unused in the window. | Own rule | Decision of 2026-12-19; Learn describes only monitoring of registration and use | A method without observed use is Investigate: a person decides whether it can be turned off. Usage that cannot be read is Skipped. Periods the workspace missed are read from Graph where Graph still keeps them; the check is Skipped when what is left leaves the verdict unproven. |
| Auth-07 | Flags a used method that is not in the allowed combinations of the planned strength. | Own rule | Our rule on use; without observed use the check is Skipped. | Periods the workspace missed are read from Graph where Graph still keeps them; the check is Skipped when what is left leaves the verdict unproven. |
| Auth-08 | Records whether the registration campaign is on, and whom it targets. | Norm | Learn, registration campaign | Skipped when Microsoft manages the campaign, or when Graph does not return whether registration is required after the snoozes. |
| Auth-09 | Checks that old-school service and shared accounts fall outside the registration campaign. | Norm | Learn, registration campaign | The account type is found by name, which never proves absence: no hit is Investigate. Passed only after a person confirms or accepts. Agents are counted apart, in Agent-01. |
| Auth-10 | Checks that the registration campaign does not rely on nested groups. | Norm | Learn, service limits: the campaign is not among the scenarios that support nested groups | Learn does not say literally that nesting is unsupported. |
| Auth-11 | Summarizes the MFA, passwordless and phishing-resistant registration counts. | Inventory | none | Readiness report, includes reporting latency. |
| Auth-12 | Counts users who are MFA-capable but not registered, and admins without a phishing-resistant method that they can use, and says per type of account what solves it. | Norm | Learn, authentication strength for external users (which methods count in the home and in the resource tenant); ZT 21782 | Every administrator from the role assignments needs a registration row; a missing row is Skipped, except for an enabled administrator from another organization, whose type of account already proves the gap. ZT 21782 makes no exception for guests, so an administrator from another organization (B2B guest or member) is Failed: Learn accepts a phishing-resistant method of an external user only from the home tenant, and that tenant cannot be read. Trust in the MFA of the home tenant is shown as a fact and never gives a pass (decision of 2026-12-22). Another organization is proven by `#EXT#` in the user principal name; an invited account with a method and a user principal name of this tenant may have been converted (Learn, convert external users) and is Skipped. A local guest account can register a method here and is judged like a member. A method that is registered but turned off, excluded, not targeted or blocked by key restrictions is Failed with the reason (decision of 2026-12-21). Key restrictions are read for administrators only. The user account of an agent cannot have a password or passkey (Learn, the agent's user account), so it is not judged here; a privileged role on it is judged by Identity-29 (decision of 2026-12-22). |
| Auth-13 | Checks the strongest registered method per user against a minimum. | Own rule | Our minimum (default: Microsoft's built-in MFA strength). ZT 21801 wants phishing-resistant for all. | The minimum is our choice, so the ZT line is the stricter view. |
| Auth-14 | Lists the registered method types per member. Sensitive, only when `CAInventory.IncludeSensitiveMethodDetails` is true. | Inventory | none | Agents are counted apart, in Agent-01. |
| Auth-15 | Asks a person to confirm SSPR settings the Graph does not show. | Judgement | ZT 21870 is not built. Manual check. | |
| Auth-16 | Checks that the custom banned password list is enforced and has at least one term. | Norm | ZT 21848; CIS 5.2.3.2 | |
| Auth-17 | Checks the lockout threshold (10 or fewer) and duration (60 seconds or more). | Norm | Learn, smart lockout defaults; ZT 21849 and 21850; CIS 5.2.3.8 and 5.2.3.9 | |
| Auth-18 | Checks the federated MFA behavior of a federated domain. | Norm | Learn, federatedIdpMfaBehavior | |
| Auth-19 | Checks that every holder of the 14 phishing-resistant admin roles needs a phishing-resistant strength on all resources. | Norm | Learn, the 14 admin roles; ZT 21783 wants it for all privileged roles; CIS 5.2.2.5 (mapped in the test) | |
| Auth-20 | Checks that administrators are blocked from using self-service password reset (allowedToUseSSPR). | Norm | Learn, concept-sspr-policy (administrator reset policy differences); ZT 21842 | No CIS control covers administrator SSPR; CIS 5.2.4 covers users. No ATT&CK tag: the setting proves no technique. |

## Condition

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Condition-01 | Inventories named locations, their trust, and whether a policy uses them. | Norm | Learn, network assignment; ZT 21865; CIS 5.2.2.14 | An unused trusted IP location is not a gap. AllTrusted counts as use. Decision of 2026-12-17. |
| Condition-02 | Checks that a policy blocks sign-ins by location for all users and all resources. | Norm | CIS 5.2.2.15 (Level 2). Learn describes it but does not require it. ZT has no test. | |
| Condition-03 | Checks the sign-in frequency of admin roles (4 hours or less); browser persistence is reported. | Norm | ZT 21825 (admins 4 hours with P2, 24 hours without); CIS 5.2.2.4 (4 hours or less, never persistent) | Learn has a template for unmanaged devices only. An interval the check does not know is Investigate when the result depends on it. Decision of 2026-12-17. |
| Condition-04 | Checks that token protection covers Exchange Online, SharePoint Online and Teams. | Norm | Learn, deployment guide; ZT 21941 (first two); CIS 5.2.2.16 (all three) | Passed when all three are covered. A pilot group is enough. |
| Condition-05 | Checks that the resilience defaults stay on. | Norm | Learn, resilience defaults: keep them on; a policy for a group or role also stops people outside it during an outage | A policy without any user or resource does not count, nor one for only external users, by guest type or by name, or only workload identities: Learn says that the backup service does not serve them. |
| Condition-06 | Checks that Continuous Access Evaluation is on. | Norm | Learn, CAE | |
| Condition-07 | Checks that device code flow is blocked for every enabled user. | Norm | ZT 21808; CIS 5.2.2.12 | Authentication transfer is checked by Condition-13. |
| Condition-08 | Flags policies with the "approved client app" grant control, which is read-only from 2026-06-30. | Norm | Learn, migrate approved client app: OR with app protection | MT.1072 also fails the OR form. Learn describes that form as the migration step. |
| Condition-09 | Counts observed sign-ins with legacy clients in the interactive and non-interactive logs. | Norm | Learn template and "Identify legacy authentication use" (also the non-interactive log); ZT 21796 (21795 is not built) | The non-interactive window is `CAInventory.ImpactLookbackDays` (default 14), shorter than the interactive one. From the non-interactive log only legacy clients are read, from Graph; an empty log is Skipped. |
| Condition-10 | Checks that an enabled policy blocks legacy authentication. | Norm | Learn template; Learn, block legacy authentication: also check the non-interactive sign-ins; ZT 21796 | Evidence after the block comes from both sign-in logs. Skipped when the non-interactive log cannot be read. A successful Exchange ActiveSync sign-in after the block stays Failed, although Learn warns the log can be inaccurate there (decision of 2026-12-19). From the non-interactive log only legacy clients are read, from Graph; an empty log is Skipped. |
| Condition-11 | Gives a breakdown of legacy sign-ins by user, app and device, when Condition-09 finds use. | Norm | Learn template; ZT 21796 | A breakdown only. The verdict is Condition-09's, so the result is Skipped with the reason "Breakdown only, verdict in Condition-09." |
| Condition-12 | Checks that the compliant network condition is enabled. | Norm | ZT 25380 | |
| Condition-13 | Checks that authentication transfer is blocked for every enabled user. | Norm | Learn, authentication transfer: block it unless there is a documented business need; ZT 21828; CIS 5.2.2.17 | A documented business need is a human decision, for all users, a group or a user: accept it with `CAInventory.AcceptedFindings`. Decision of 2026-12-22. |
| Condition-14 | Checks that every enabled user has to do MFA every time for Microsoft Intune Enrollment. | Norm | CIS 5.2.2.11; Learn describes the same policy | The compliant device in the Learn steps is an example and is not judged. An interval the check does not know is Investigate when the result depends on it. Decision of 2026-12-22. |
| Condition-15 | Checks that sessions on unmanaged devices end within a set time and that the browser session is never persistent. | Norm | Learn template "Require reauthentication and disable browser persistence"; CIS 5.2.2.13 for the upper limit of 7 days | CIS asks for this limit on every device; this check proves it for unmanaged devices only. The 1 hour in the Learn template is an example: it is shown and does not decide. A second policy that makes the session always persistent is Investigate when it reaches a user on an unmanaged device: Learn does not say which one wins. So is an interval the check does not know, when the result depends on it. Decision of 2026-12-22. |
| Condition-16 | Checks that inactive users are signed out of the Microsoft 365 web apps within 3 hours. | Norm | CIS 1.3.2 for the 3 hours; Learn, idle session timeout | CIS also asks for a Conditional Access policy; this check does not judge it. A longer or absent timeout passes only when every user needs a managed device for all resources, Exchange, SharePoint and Teams included; when that rests on a filter a person must judge, it is Investigate. Decision of 2026-12-22. |
| Condition-17 | Checks that downloads in the browser are restricted on unmanaged devices. | Norm | ZT 41080; Learn, Zero Trust identity (restricted session) and Defender for Cloud Apps best practices | Monitor only does not count, and neither does a restriction on other apps only. No user covered is Failed. Partly covered, or a restriction that is set in Defender, SharePoint or Exchange, is Investigate: Graph does not return those settings. So is a policy of which an application filter decides whether it holds SharePoint and OneDrive. Decision of 2026-12-22. |

## Device

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Device-01 | Counts Entra device objects and Intune managed devices. | Inventory | none | |
| Device-02 | Checks that each platform with Intune managed devices has an assigned device compliance policy. | Norm, with one own rule | Learn ("create a policy for each PC, phone, or tablet platform"); ZT 24541, 24542, 24543, 24545, 24547 (24546 is enrollment, 24544 does not exist). ZT 24541 fails a tenant without a Windows policy even with no Windows device, so the platform rule differs from ZT there. | Decision of 2026-12-18: a platform without managed devices is not judged, because a policy for it protects no device. Device-05 still covers devices without a policy. |
| Device-03 | Counts the compliant managed devices and fails a non-compliant recently used device under a compliance requirement. | Own rule | Decision of 2026-12-17. No norm gives a percentage, so the threshold is our choice. | The grace period does not count as a failure. |
| Device-04 | Cross-checks compliant-device requirements in policies against compliance policy coverage per platform. | Own rule | Our consistency rule. ZT 24824 asks a different question. | No policy that requires a compliant device means nothing was tested: Skipped. |
| Device-05 | Checks that devices without a compliance policy are marked not compliant by default. | Norm | Learn; ZT 24541, 24542, 24543, 24545, 24547; MT.1054 | |
| Device-06 | Checks that the compliance reporting period is 30 days or less. | Own rule | No norm publishes a value (Zero Trust, CIS and CISA do not). The limit is our choice; the Microsoft default is 30 days. | |
| Device-07 | Checks that device registration and join is covered by a Conditional Access policy, and that the device limit is 10 or fewer. | Norm | Learn, manage device identities: use the "Register or join devices" user action; ZT 21872 (legacy setting); ZT 21837 (device limit of 10) | Decision of 2026-12-18: the legacy MFA setting alone fails, and the policy must reach every enabled user. |
| Device-08 | Checks that personal (BYOD) device enrollment is blocked per platform. | Norm | CIS 4.2 (Level 1) | Decision of 2026-12-17. The default restriction counts, per platform. A fully blocked platform also passes. Read from the beta API, because v1.0 does not return the Android Enterprise restriction. |
| Device-09 | Checks that the app protection policy exists and is assigned. | Norm | ZT 24827 | |
| Device-10 | Checks that a mobile threat defense connector is enabled for the platforms that need threat level. | Norm | Learn, Mobile Threat Defense connector status | No compliance policy that requires a threat level is Skipped. The connector can also feed app protection, which this check does not read. |
| Device-11 | Compares per platform who falls under an app protection requirement with who has an app protection policy. | Own rule | Learn: "Require app protection policy is enforced when the app supports that grant control." ZT 24548 and 24549 check only that a policy exists and is assigned. | A policy with approved client app or app protection counts as an app protection requirement (decision of 2026-12-19). No relevant policy is Skipped, and so is a policy that applies to no enabled user. Whom the policy applies to is decided per user with the same rule as the coverage checks, guests by their guest type. Who is in scope and who is covered is read from Graph; no log is needed. A group or role that cannot be read never hides a user who is certainly in scope and certainly not covered: Learn says that a user without an app protection policy is prevented from access. |
| Device-12 | Checks that access from unknown or unsupported platforms is blocked for every enabled user. | Norm | Learn, conditions: recommends a policy for unsupported platforms. MT.1015 asks for one policy. | MT.1015 is looser: it accepts a block for all platforms without an excluded platform. We check coverage per user. |
| Device-13 | Checks that everyone who actively holds one of the 14 administrator roles or a privileged role, built-in or custom, needs a compliant or hybrid joined device for all resources. | Norm | Learn template for administrators (14 roles as the minimum); Learn, privileged access devices; ZT 21830 for the privileged label; CIS 5.2.2.9 | Roles on an administrative unit count. An app that a policy excludes must be covered by another policy, except the ones Learn recommends to exclude (Subscription Activation and Defender for mobile). Other apps can be accepted for a year (CIS 5.2.2.9). Holders of other roles are shown and do not decide. Decision of 2026-12-22. |
| Device-14 | Checks that every enabled internal user needs a managed device for all resources. | Norm | Learn template "Require device compliance"; ZT 21892; CIS 5.2.2.9 | Compliant and hybrid joined both count. An app that a policy excludes must be covered by another policy, except the ones Learn recommends to exclude (Subscription Activation and Defender for mobile). Other apps can be accepted for a year (CIS 5.2.2.9). App protection alone is Failed. External users are left out (Identity-20). Decision of 2026-12-22. |

## Agent

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Agent-01 | Counts agent identities, blueprints and the user accounts of agents. | Inventory | none | |
| Agent-02 | Checks that Conditional Access blocks agent identities and the user accounts of agents unless they are approved. | Norm | ZT 61009; Learn: a policy for one type does not cover the other | Decision of 2026-12-22. |
| Agent-03 | Checks that agents at high risk are blocked. | Norm | Learn, best practices for Agent ID; ZT 61012 (agent identities only) | Medium risk for the user accounts of agents is an example in Learn: it is shown and does not decide. Decision of 2026-12-22. |
| Agent-05 | Checks that every agent has a sponsor and an owner, and that no disabled agent remains. | Norm | Learn: at least one sponsor is required; ZT 61014 for the owner and disabled agents; ZT 61013 for the sponsor | Learn is not consistent about the owner, so ZT 61014 decides. Decision of 2026-12-22. |

## Emergency

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Emergency-01 | Checks that there are at least two emergency access accounts. | Norm | Learn, emergency access ("two or more"); ZT 21835 | ZT 21835 gives Investigate above two accounts, Learn does not. CIS 1.1.2 is not tagged: Maester's bundled cis-m365 framework has no 1.1.2 entry (it has 1.1.1, 1.1.3 and 1.1.4). Decided 2026-12-18. |
| Emergency-02 | Checks that the emergency accounts are cloud-only. | Norm | Learn, emergency access; ZT 21835 | |
| Emergency-03 | Checks that the emergency account is excluded from every policy that can block or restrict. | Norm | Learn, emergency access; ZT 21835 | Report-only policies block nothing. |
| Emergency-04 | Checks that the emergency account is outside the registration campaign. | Norm | Learn, emergency access; ZT 21835 | |
| Emergency-05 | Checks that the emergency account was tested within the window. | Norm | Learn, emergency access (Microsoft states a cadence); ZT 21835 | |
| Emergency-06 | Asks a person to validate credential storage, PAW use and the emergency procedure. | Judgement | Human judgement. The tenant cannot show these. | |
| Emergency-07 | Checks that the emergency account can sign in with a strong method. | Norm | Learn, emergency access: passkey (FIDO2) with a security key, or certificate-based authentication; ZT 21835 | Decision of 2026-12-21 replaces the one of 2026-12-19: what counts is Microsoft's built-in Phishing-resistant MFA strength (the combinations of the strength in Graph), so a security key, a passkey in Authenticator or on Windows, a synced passkey, Windows Hello for Business, Platform Credential and a multifactor certificate count, as far as the methods policy allows them: turned on, targets, passkey profiles and key restrictions (AAGUID, read from the FIDO2 keys only when a profile enforces them). Attestation is not checked; Learn says no attribute is guaranteed without it, so the AAGUID that Graph returns is trusted. A single-factor certificate does not count. An unknown report value is Investigate and names the detected value. |
| Emergency-08 | Checks that a way in exists that does not depend on PIM activation. | Norm | Learn, emergency access: Global Administrator permanently active, not eligible | |
| Emergency-09 | Checks that the emergency account uses the .onmicrosoft.com domain. | Norm | Learn, emergency access | CIS 1.1.2 audit names the domain, but it is not tagged: Maester's cis-m365 framework has no 1.1.2 entry. Decided 2026-12-18. |
| Emergency-10 | Checks that an alert is raised for every sign-in of an emergency account. | Norm | Learn, emergency access: alerts for every use | Azure Monitor and Microsoft Sentinel rules can be read. An alert in another tool needs a person to confirm it. Decision of 2026-12-22. |

## Evidence

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Evidence-01 | Summarizes sign-ins in the window: total, failed and with Conditional Access applied. | Inventory | none | Not seeing a sign-in in the window is not proof of non-use. |
| Evidence-02 | Lists applications with interactive sign-ins and no Conditional Access applied. | Norm | Learn: a baseline policy for all users and all resources without exclusions; the policy intent cannot be enforced on excluded users | Coverage is read per policy result in the sign-in, not from the overall status, which Learn says can show success when no policy applied. Covered: at least one enabled policy has result success or failure. Only notApplied, notEnabled, notAppliedAllAppsExclusion or report-only is Failed. Only successful sign-ins count, because Conditional Access applies after the first factor (Learn). A result that cannot be read (unknown) is Skipped. Configured emergency accounts and Windows sign-in are shown, not counted (decision of 2026-12-19). No sign-ins read is Skipped. |
| Evidence-03 | Counts Conditional Access policy changes in the window. | Inventory | none | |
| Evidence-04 | Checks that sign-in and audit logs go to a destination you keep. | Norm | ZT 21860 (same 15 categories); Learn: the destination must exist | Every destination type (workspace, storage account, event hub, partner) is checked for existence. A removed destination is Failed, one that cannot be read is Skipped (decision of 2026-12-19). |
| Evidence-05 | Gives the window you can actually use, from the Log Analytics retention or the Graph retention. | Own rule | Our rule on evidence | |
| Evidence-06 | Checks whether the effective window equals the desired one and whether diagnostic settings exist. | Own rule | Our rule on evidence | |
| Evidence-07 | Checks that no user has high risk that nobody handled. | Norm | ZT 21861 (no user at risk with level high); Learn, risk feedback: a user confirmed compromised is set to high and stays risky until remediated, and confirming a user safe removes the risk. CIS has only the policy (5.2.2.6, `Evidence-09`). | No source sets a limit for medium and low, so those users are listed and do not count. A deleted account is listed and does not count, because an administrator cannot dismiss its risk (Learn); ZT does count it. Decision of 2026-12-23. |
| Evidence-08 | Counts risk detections in the window. | Inventory | none | |
| Evidence-09 | Checks that risk policies cover every enabled user, for high user risk and for medium and high sign-in risk, on all resources. | Norm | Learn, risk policies: include all users, exclude emergency access; ZT 21797 and 21799; CIS 5.2.2.6 and 5.2.2.7 | Coverage is measured: each part (high user risk, high sign-in risk, medium sign-in risk) is measured on its own, against all enabled users. External users are left out (Learn, Authentication and Conditional Access for External ID: exclude them from risk policies). A user who is blocked and also has to remediate is Failed: Learn says that a block overrides remediation and advises to assign a user to only one of them. A block that leaves apps out counts too: Learn does not describe that case (decision of 2026-12-22). A policy narrowed by a location or another condition does not count. Policies per device platform count together when no platform is left open. A group that cannot be read is Skipped (decision of 2026-12-19). Skipped without Entra ID P2 (decision of 2026-12-21). ZT 21799 asks for high sign-in risk only; Learn asks for medium or high and decides. Reauthentication every time is a recommendation in Learn: without it the check reports it and does not fail. ZT 41083 asks for a phishing-resistant strength; Learn also accepts the MFA strength, so the difference is shown (decision of 2026-12-22). |
| Evidence-10 | Checks that the workspace missed no sign-in logs in the window: no reported stop or drop of ingestion, and no silent period in which Graph does hold sign-ins. | Own rule | Our rule on evidence. Learn, daily cap and monitor workspace, describes the events and their effect; no published source tests them. | A daily cap that was not reached is shown, not Failed. Without a workspace or read access, or with a silent period Graph can no longer confirm, the check is Skipped. Decision of 2026-12-22. |

## Govern

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Govern-01 | Lists the exclusions in Conditional Access and checks that each one is accounted for (owner, reason, review). | Norm | Learn, access reviews for exclusions | |
| Govern-02 | Asks a person to confirm the governance questions in the manual register. | Judgement | Human judgement. The tenant cannot show these. | |
| Govern-04 | Checks the lifecycle dates in `config/lifecycle-dates.json` against the run date. | Norm | Learn, lifecycle dates of the features Conditional Access relies on | The catalogue records when it was last reviewed. A catalogue without a review date, or one reviewed more than 180 days ago, is Investigate (decision of 2026-12-19). A related check that failed still fails it. |
| Govern-05 | Tests the check catalog itself: every test has a CheckId, a matching title and severity, and its metadata. | Own rule | Our rule on the catalog. It tests the pack, not the tenant. | |

## Report

| Test | Purpose | Basis | Source of truth | Note |
|---|---|---|---|---|
| Report-01 | Adds the Rollout waves, Registration and methods, and Policy impact pages to the report. | Not a check | Report page, no CheckId in `config/checkids.json`. | It does not count toward the pass rate. Policy impact reads the periods the workspace missed from Graph and names them. |

## Maester tests beside ours

Maester has its own Conditional Access tests (`MT.<id>`). Most of them ask for one policy that does something. Ours ask for coverage per user, so a tenant can pass the Maester test and fail ours.

- **MT.1020** (Identity-05): changed our check, which now follows the sync account exclusion.
- **MT.1265** (Identity-07): changed our check, which now reads the processing status.
- **MT.1072** (Condition-08): stricter than ours. Kept, because Learn describes the OR form as the migration step.
- **MT.1015** (Device-12): looser than ours. It accepts a block for all platforms without an excluded platform.

## Checks where the source does not fully decide

These checks depend on our own choice, a human judgement or an open question. Discuss them before you change the verdict.

- **Device-03**: the threshold is our choice (decided on 2026-12-17).
- **Auth-13**: the minimum is our choice. Zero Trust wants phishing-resistant for everyone.
- **Identity-13**: Learn calls the protected action an extra layer. Zero Trust makes it a check, and that decides.
- **Condition-13**: whether there is a business need for authentication transfer is a human decision. Without an accepted need, an open transfer fails.
- **Condition-15**: Learn does not say which policy wins when one says never and another says always persistent. That is Investigate, when a user gets both on an unmanaged device. All tabs in a browser session share one session token ([session lifetime](https://learn.microsoft.com/entra/identity/conditional-access/howto-conditional-access-session-lifetime)), so other apps or locations do not keep the two apart.
- **Condition-17**: Learn leaves open which users and apps need the restriction. Partly covered is therefore Investigate.
- **Identity-28**: which apps matter is a human decision.
- **Evidence-10**: our own rule, because no published source tests it.
- **Identity-02, Identity-04, Identity-14, Auth-15, Emergency-06, Govern-02**: human judgement. The check asks a person.
- **Evidence-07**: that a deleted account does not count is our own choice. Zero Trust does not treat deleted accounts apart.
- **Identity-08**: a restricted management administrative unit blocks access reviews and PIM for the groups inside it (Learn). A role-assignable group avoids this conflict.

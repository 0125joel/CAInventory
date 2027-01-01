# Changelog

All notable changes to the CAInventory native Maester pack (`0125joel.cainventory`, code `CA.Inv`).

## 0.4.0

Twenty-one new checks: on sessions, devices and authentication flows, on the MFA service settings, on SMS and voice, on managed devices, on app protection, on workstations for administration, on your own apps, on guest sessions, on who may hold a privileged role, on insider risk and one on gaps in the logs. Every result now follows one rule: Passed and Failed only when it is proven, and Review required for everything that could not be read or decided. **Expect different results after this update**, also when nothing changed in your tenant. The pack now has 129 checks. No new required permissions; one optional permission makes the Policy impact page faster and reads older sign-ins.

### Added

- `Condition-13` Authentication transfer blocked: fails when a user is not covered by an enabled policy that blocks authentication transfer on all resources (Microsoft Learn, Zero Trust Assessment test 21828, CIS 5.2.2.17). A documented business need can be accepted in `CAInventory.AcceptedFindings`, for all users, a group or a user.
- `Condition-14` MFA every time for Intune enrollment: fails when a user can enroll a device without MFA every time, and no policy blocks it (CIS 5.2.2.11, Microsoft Learn). Skipped without an Intune license.
- `Condition-15` Sessions limited on unmanaged devices: fails when a user has no sign-in frequency of 7 days or less, or no browser session that is never persistent, on unmanaged devices (Microsoft Learn template, CIS 5.2.2.13). Investigate when that depends on a device filter a person must judge, or on an interval the check does not know, or when another policy makes the browser session always persistent.
- `Condition-16` Idle session timeout of 3 hours or less for Microsoft 365 web apps: fails when the timeout is longer than 3 hours or absent and not every user needs a managed device (CIS 1.3.2, Microsoft Learn). Investigate when the managed device depends on a filter a person must judge.
- `Condition-17` Downloads on unmanaged devices restricted: fails when no policy restricts them or covers no user (Zero Trust Assessment test 41080, Microsoft Learn). Investigate when the restriction is only partly proven; `CAInventory.ManualConfirmations` can confirm it.
- `Condition-18` Remember MFA on trusted devices is off: fails when the MFA service setting is on (Microsoft Learn). Skipped when it is on without Entra ID P1.
- `Condition-19` No MFA trusted IPs in the service settings: fails when an IP range or federated users on the intranet skip MFA (Microsoft Learn). Skipped when something is set without Entra ID P1. The addresses are not shown.
- `Condition-20` Users cannot create app passwords: gives Investigate when the MFA service setting allows them, because Microsoft Learn, the Zero Trust Assessment and CIS do not ask to turn them off. Existing app passwords are not read.
- `Evidence-10` No gaps in the sign-in logs: fails when the workspace reported that its daily cap or ingestion rate limit cost it data, or when it is silent in a period in which Graph does hold sign-ins (our own rule; Microsoft Learn describes the events). Passed when no workspace receives the logs, because `Evidence-06` judges that.
- `Device-13` Managed device required for administrators: fails when someone who holds an administrator role or a privileged role can get in without a compliant or hybrid joined device, on any resource (Microsoft Learn template for administrators, CIS 5.2.2.9). Investigate when that depends on a device filter a person must judge.
- `Device-14` Managed device required for all users: fails when an enabled internal user can get in without a compliant or hybrid joined device, on any resource; app protection alone does not count (Microsoft Learn template, Zero Trust Assessment test 21892, CIS 5.2.2.9). Investigate when that depends on a device filter a person must judge.
- `Device-15` App protection required on iOS and Android: fails when an enabled member can get in on iOS or Android without a protected app, on any resource (Microsoft Learn, Zero Trust Assessment test 24827). App protection or an approved client app counts; a compliant device or an approved client app alone does not. Skipped without Entra ID P1 or Intune.
- `Device-16` Administration only from chosen workstations: fails when an administrator can open an admin portal from an ordinary company device, also a compliant one (Microsoft Learn, Zero Trust Assessment test 21830). Investigate when that depends on a device filter a person must judge.
- `Identity-26` Guest sessions limited to 24 hours: fails when a guest does not have to sign in again within 24 hours on every resource (Zero Trust Assessment test 21824). Passed without guests.
- `Auth-21` SMS and voice calls are off as authentication methods: fails when one of the two is on, for everybody or for a group (Zero Trust Assessment test 21804, Microsoft Learn). Investigate when both are off but the migration from the old MFA and password reset policies is not complete, because a method that is on there still works.
- `Condition-21` Users with an elevated insider risk are blocked: fails when no policy that is on acts on insider risk Elevated for a user (Microsoft Learn template). Investigate when such a policy does less than the template, for example only for Office 365. Skipped without Entra ID P2 or Insider Risk Management.
- `Emergency-10` Alert when an emergency account signs in: passes when an Azure Monitor or Microsoft Sentinel rule raises an alert at every sign-in of each emergency account (Microsoft Learn, MCSB PA-5). Investigate when no such rule is found, because the alert can be in another tool; confirm that in `CAInventory.ManualConfirmations`. `Emergency-06` no longer asks whether the alert exists.
- `Identity-27` Own apps are blocked at high risk: fails when an enabled single-tenant app of the tenant is not blocked at service principal risk High (Microsoft Learn, Zero Trust Assessment test 21883). Skipped without Workload Identities Premium.
- `Identity-28` Own apps with a credential work only from known networks: fails when no app with a secret or certificate is limited to chosen IP ranges (Microsoft Learn, Zero Trust Assessment test 21884). Investigate when some apps are open. Skipped without Workload Identities Premium.
- `Identity-29` No app, managed identity or agent holds a privileged role: fails when one does, active, eligible or through a group (Zero Trust Assessment test 21836).
- `Identity-30` Privileged roles are held by cloud-only accounts: fails when a synchronized account holds a role that Microsoft labels as privileged, active, eligible or through a group (Microsoft Learn, Zero Trust Assessment test 21814).
- `CAInventory.AcceptedFindings` also takes an excluded app (app id) for `Device-13`, `Device-14`, `Device-15` and `Identity-26`, a method (`Sms` or `Voice`) for `Auth-21`, the app id of your own app for `Identity-28`, and the object id of an app, managed identity or agent for `Identity-29`.

`Condition-15`, `Condition-16` and `Condition-17` count policies per device platform together when they leave no platform out, for example a managed device on Windows and iOS and a block on every other platform.

### Changed

#### What a result means

- **Three clear results:** Passed and Failed are given only when they are proven. Everything that could not be read or decided is Review required (`Investigate`), with the reason. Skipped is left for a missing license and for a check that only lists. **Expect different results.**
- **Everything read and nothing wrong is Passed:** this also holds when the tenant does not have what the check judges, for example no policy that excludes a group, no federated domain, no guest or no managed device. This can turn Skipped into Passed for `Auth-12`, `Auth-18`, `Device-02`, `Device-04`, `Device-07`, `Device-09`, `Device-10`, `Device-11`, `Emergency-03`, `Evidence-02`, `Evidence-09`, `Foundation-04`, `Foundation-05`, `Foundation-07`, `Foundation-10`, `Foundation-12`, `Foundation-14`, `Foundation-15`, `Govern-04`, `Identity-03`, `Identity-04`, `Identity-05`, `Identity-06`, `Identity-07`, `Identity-08`, `Identity-10`, `Identity-20`, `Identity-21` and `Identity-24`. `Condition-12` stays Skipped without a compliant network location, because Global Secure Access is then not in use.
- **Checks that only list are Skipped, with the reason "Inventory, not a control.":** `Auth-06`, `Auth-07`, `Auth-08`, `Auth-09`, `Auth-10`, `Condition-11`, `Device-03`, `Evidence-05` and `Identity-02` joined them, because what they find proves no gap. They keep their tables, have severity Info, and a rollout wave does not wait for them. Six have a new title: `Auth-06` "Methods that are on but not used", `Auth-07` "Methods in use that fit no authentication strength", `Auth-09` "Possible service accounts in the registration campaign", `Auth-10` "Nested groups in the registration campaign", `Device-03` "Compliance state of managed devices" and `Identity-02` "Possible service and shared accounts".
- **A missing license is Not applicable:** a check that needs Entra ID P1 or P2, Governance, Workload ID Premium or Intune is Skipped when the tenant does not have that license, also when Graph refuses the read because of it, as with `Identity-18`. A proven result stays.
- **A read error is Review required, not Skipped:** when Microsoft Graph, Azure or Log Analytics gives an error on data that a check needs, every check gives Investigate, with the reason and the missing permission when it is known. **Expect different results** when a permission is missing or a read fails. That also goes for a check that needs Azure or Log Analytics when there is no connection, and for a value that Graph leaves out of its answer, such as in `Auth-02`, `Auth-20`, `Device-06`, `Emergency-04`, `Evidence-04`, `Identity-17` and `Identity-25`.
- **A user who cannot be judged is Review required, not Skipped:** when a read that decides whether a user is covered fails, or something else stands between a user and a verdict, these 16 checks give Investigate instead of Skipped: `Condition-02`, `Condition-03`, `Condition-07`, `Condition-10`, `Condition-13`, `Condition-14`, `Condition-17`, `Device-07`, `Device-12`, `Foundation-03`, `Foundation-04`, `Foundation-09`, `Foundation-16`, `Foundation-17`, `Identity-22` and `Identity-26`. A missing license stays Skipped. **Expect different results.** `Foundation-04` is Passed when no enabled account is left to check, and `Foundation-03` is Review required when `isEnabled` is missing.
- **Target set without a policy to judge:** a check that reads policies is Review required when your target set matches no policy, or when every policy in it is Off. It was Skipped. `Foundation-06` stays Failed.
- **Entries you can remove from your settings:** `CAInventory.ManualConfirmations` no longer counts for `Auth-09`, `Identity-02` and `Identity-04`, and `CAInventory.AcceptedFindings` no longer for `Auth-09` and `Identity-02`. `Auth-09` and `Identity-02` only list now; in `Identity-04` you accept each account in `CAInventory.AcceptedFindings`. Old entries are ignored.

#### How policies are read

- `Device-14`, `Device-12`, `Device-13`, `Foundation-09`, `Foundation-16`, `Foundation-17`, `Auth-19`, `Condition-02`, `Condition-03`, `Condition-07`, `Condition-13`, `Condition-14`, `Identity-21`, `Identity-22`, `Identity-23` and `Identity-26` count a browser policy and an apps policy together, per user, as platforms already count together. Before, such a pair gave Failed. With only one of the two, the result says which client apps are open.
- A browser or apps policy that does not reach every user or guest is no longer described as covering them for that client app. The step then asks for a policy for all client apps.
- **Policy plans (preview):** every rule of a Conditional Access policy plan now counts like a policy, under the name `Plan > Rule`, with the conditions of the plan and of the rule added up (Microsoft Learn). Until now the pack did not see them. **Expect different results** when your tenant has policy plans. A rule gets no link to the portal, and `Foundation-11` does not count rules toward the limit of 240. When the plans cannot be read, the checks that read policies are Review required.
- **Custom roles in a policy:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy no longer includes or excludes anyone. **Expect different results** when you have such a policy. This goes for every check that measures which users a policy reaches: the coverage checks in Foundation, Identity, Auth, Condition and Device, and `Condition-04`, `Device-11`, `Emergency-03`, `Foundation-07`, `Foundation-10`, `Foundation-12`, `Govern-01`, `Identity-03`, `Identity-04`, `Identity-05` and `Identity-11`. A role that no longer exists is treated the same way. The coverage checks name a policy that an uncovered user would fall under through a custom role. A role definition that decides the result and cannot be read gives Review required.
- **A policy that applies to nobody:** it no longer counts in `Condition-04`, `Condition-06`, `Device-03`, `Device-04`, `Device-09`, `Device-11`, `Foundation-12` and `Identity-11`. That is a policy in which everything included is None, a custom or deleted role, or something it also excludes (Microsoft Learn). **Expect different results** when you have such a policy: `Condition-04` and `Identity-11` no longer pass on it, and the others no longer fail on it.
- **Policies for accounts of agents:** the checks that say what a policy does for people (`Condition-04`, `Device-09`, `Device-11` and `Identity-11`) no longer count a policy that targets only accounts of agents. `Device-03` no longer fails on such a policy, and `Device-04` judges it for Windows only. The pack also reads the new Graph field for these accounts.
- **Policies limited to agent access:** they no longer count as coverage. A policy for all users can be limited to access through an assistive agent (Microsoft Learn). The result names the condition. `Condition-04` follows the same rule: a location, risk, authentication flow or agent condition no longer counts, and the platform, client app and device filter conditions from Microsoft's deployment guide still do.
- **Policies for only an authentication context:** they apply when an app or action asks for the context, not at a normal sign-in. **Expect different results**: `Device-04`, `Device-09`, `Device-11`, `Identity-03`, `Identity-04`, `Identity-20` and `Identity-24` no longer count them. The device and guest checks name them. The checks also no longer advise to exclude users from such a policy, because Microsoft Entra ID then grants the context without a control.
- **MFA or a custom control:** a policy that lets people choose between MFA and a custom control no longer counts as a policy that requires MFA, because a custom control cannot meet an MFA requirement (Microsoft Learn). **Expect different results** when you have such a policy: `Auth-19`, `Device-07`, `Foundation-09`, `Foundation-12`, `Foundation-16`, `Foundation-17`, `Identity-11`, `Identity-13`, `Identity-21`, `Identity-22` and `Identity-23` can now fail. A policy that requires both still counts. Microsoft retires custom controls in early 2027.
- **Applications left out with a filter:** a policy can leave applications out by name, but also with an application filter. The checks now see both. **Expect different results** when you use such a filter: `Auth-19`, `Condition-10`, `Identity-21` and `Identity-23` no longer count the policy as one for all resources, so they can now fail. `Condition-04`, `Foundation-16` and `Foundation-17`, and the new `Condition-14` and `Condition-17`, ask What If of Conditional Access when the result depends on such a filter, also on one that adds applications. They give Investigate only when What If has no clear answer. `Condition-03` names the filter in the result. Two policies can complete each other: one leaves out the applications of a filter, the other is for only those. `Device-13`, `Device-14`, `Evidence-09`, `Foundation-12` and `Identity-26` now see that, and are Review required when the two filters are not the same. In `Foundation-12` an MFA baseline with a filter that only adds applications is now a complete baseline, so Failed can become Passed.
- **The pack asks What If of Conditional Access:** which apps belong to Office 365, and which apps an application filter matches, is not in a policy. What If knows both. It simulates a sign-in and changes nothing, and it needs no new permission. A question takes about a second, and the pack only asks about an app that a group or a filter decides, at most 100 times in a run. Without an answer the checks use the list in `config/app-groups.json` and stay careful.
- **A policy with None as target resource:** it applies to no sign-in. **Expect different results** when you have such a policy: `Condition-05`, `Condition-06`, `Emergency-03`, `Foundation-07`, `Foundation-10`, `Identity-03`, `Identity-04` and `Identity-05` no longer count it. `Condition-05` also leaves out a policy that names no user, and one for only external users or only workload identities, because the backup service of Microsoft does not serve them (Microsoft Learn). When such a policy names users, it reads who they are.
- **A setting the pack does not know:** Microsoft adds settings to policies, and Graph returns some that are not documented yet. Such a setting never counts as protection: a condition, a grant control next to a known one, a state, a new word among the users or apps, or any other property with a value. **Expect different results** when a policy has one: the result is Investigate when only that setting decides it, and names the policy, the setting and both outcomes. A gap that is there without the setting too stays Failed. That goes for `Device-04`, `Device-11` and `Govern-01` as well: a policy with an unknown state that has nothing to do with them no longer stops the check. `Condition-08`, `Device-09`, `Foundation-01` and `Identity-07` no longer count a policy with an unknown state as one that is on.
- **A choice between controls:** one shared rule now decides for every check whether a policy requires MFA, a managed device, app protection or risk remediation, or leaves another way in.
- **An authentication strength of one factor:** Microsoft Entra ID allows a custom strength that is not MFA, for example only a QR code (Microsoft Learn). It no longer counts as MFA. **Expect different results** when you use such a strength: `Device-07`, `Evidence-09`, `Foundation-09`, `Foundation-16`, `Foundation-17`, `Identity-11`, `Identity-13` and `Identity-22` can now fail.
- **A sign-in frequency with an interval the pack does not know**, for example a new option of Microsoft: `Condition-03` gives Investigate when the result depends on it, and so do the new `Condition-14`, `Condition-15` and `Identity-26`. `Evidence-09` shows it as not known, because the interval does not decide there.
- **An app in a group of apps:** the Azure portal is part of both Microsoft Admin Portals and the Windows Azure Service Management API (Microsoft Learn). The second group also holds the Log Analytics API and the Application Insights API. When one policy leaves out such a group and another policy the other group, or an app of it, no policy covers that app. The checks now also see that a policy for such a group holds its apps. `Foundation-16` and `Foundation-17` now need every known app of their group in a policy that counts. **Expect different results** when you leave out one of these groups or an app of it: `Evidence-09` and `Foundation-12` can now fail, and both can also pass. `Foundation-17` can now fail when a policy for all apps leaves out Office 365, which holds two of the admin portals, and `Foundation-16` when it leaves out the Azure portal. `Foundation-12` judges the Windows Azure Service Management API as a group too: a policy that leaves out one of its apps does not cover it. When only What If knows whether an app is part of a group and it gives no answer, a check that depends on it is Review required, and no longer Failed when another policy is for that group. The same goes for an app that only the application filter of another policy can cover. A policy that names every app of a group one by one holds that group. **All agent resources** is read as a group as well. The new `Device-13`, `Device-14` and `Identity-26` see it as well.
- **Blocked users in the other checks:** `Auth-19`, `Condition-03`, `Condition-07`, `Condition-10`, `Condition-13` and `Device-12` count a user whom a policy blocks at every sign-in as covered too, and never tell you to add people to such a policy.
- **Blocked users in the MFA checks:** `Foundation-09`, `Foundation-16` and `Foundation-17` count a user whom a policy blocks at every sign-in as covered, because a block wins from every other policy (Microsoft Learn). **Expect different results** when you block a group instead of asking it for MFA. The last two also name a policy that asks for MFA in only some client apps, and pass when a block leaves out nobody but the allowed accounts.
- **Only an emergency account left to judge:** the checks that count users are Review required, when the only users are emergency accounts that no counted policy covers. They passed with "0 of 1 user is covered". `Auth-19`, `Condition-03` and `Foundation-17` judge administrators, and are Passed when a policy is in place and nobody else holds one of the roles.
- **Compliant or hybrid joined device:** only Windows supports hybrid join (Microsoft Learn), so a policy that accepts either device still asks for a compliant device on iOS, Android, macOS and Linux. **Expect different results** when you have such a policy: `Device-03` and `Device-04` now count it there. On Windows `Device-03` looks at the join type of the device. `Device-04` is Passed when such a policy leaves no platform to compare.

#### Rollout waves and report pages

- Rollout waves: an inventory no longer keeps a wave closed, and a condition without anything to judge is Ready. `Emergency-08` is now a condition next to `Emergency-01` and `Emergency-02`, and `Emergency-10` next to `Emergency-06`. Without proof, the last two need your confirmation and do not block the wave.
- Rollout waves: three labels say what their checks measure, with no percentage. The registration label, the token label (`Condition-04`) and the CAE label (`Condition-02` checks a geographic restriction) changed.
- Registration and methods page and the End users wave: both count registered external MFA. A user whose external MFA cannot be read is shown as Unknown, with the reason, and is no gap.
- **Policy impact reads its sources at the same time:** `Report-01` used to wait for Log Analytics before it read the missing periods and the last hours from Graph. It now reads both together, and several parts of Log Analytics at once, within the request limits of Microsoft. The page and its numbers stay the same.
- The Policy impact page says so when a custom control was not met.
- The note about policies that exclude applications, in the summary of the coverage checks, now also counts an application filter in exclude mode. No verdict changes by it.

#### Reading and speed

- **Sign-ins older than 30 days:** Graph keeps 30 days, so until now `CAInventory.LookbackDays` (90 by default) had no effect beyond that. `Condition-09`, `Condition-11`, `Evidence-01` and `Evidence-02` now read older interactive sign-ins from Log Analytics, and from Microsoft Defender for the days the workspace does not hold. **Expect different results** when you have a workspace or Defender: `Condition-09` and `Evidence-02` can fail on a sign-in of up to 90 days ago, also when you closed the gap since. The result names the days that no source holds. Set `CAInventory.LookbackDays` to 30 to judge only what Graph holds.
- A lost connection while the sign-in log is read from Graph is tried again instead of skipping the checks.
- The search for gaps in the Log Analytics sign-in logs now works in the same five-minute blocks on every run. Counted from the moment of the run, the same sign-ins could give a gap one time and none the next (`Auth-05`, `Auth-06`, `Auth-07`, `Evidence-10` and the Policy impact page).
- **Policy impact can read missing periods from Microsoft Defender:** when Log Analytics misses many sign-ins, for example after its daily cap, Graph needs a long time to fill in those periods. With the optional permission `ThreatHunting.Read.All` the page reads them from Defender advanced hunting. The numbers stay the same, and the page names the source of each period. Without the permission, or when Defender cannot answer, Graph is used as before.
- `config/ca-options.json` lists every option of a Conditional Access policy, in the order in which Conditional Access reads a policy, with its Graph property, status and source, and the properties that Graph returns without documentation. It replaces `config/ca-policy-known-properties.json`, which nothing used.

#### Foundation

- `Foundation-03`: security defaults that are off in a tenant without Entra ID P1 are Failed, where they were Skipped. Microsoft asks to turn them on when Conditional Access cannot be used. **Expect different results** in such a tenant.
- `Foundation-04`: an account that was deleted while the check ran no longer makes it Skipped.
- **Faster in a busy tenant:** `Evidence-02` judges sign-ins with the same policy results once, and `Condition-09`, `Condition-11`, `Evidence-01` and `Evidence-02` read the days before the last 30 while Graph is still reading. The results do not change.
- **A workspace that cannot be read:** when the diagnostic settings name several workspaces and Azure refuses one or does not find its subscription, the checks use the other one that gets the same sign-in logs, whatever subscription is selected. `Evidence-05`, `Evidence-10` and `Emergency-10` name the workspace that was not read. Before, every check on the log was Investigate. `Evidence-04` names every destination that it could not check, each with its reason.
- **Facts instead of guesses:** without configured emergency accounts, the coverage checks, `Govern-01`, `Identity-10`, `Identity-21` and `Identity-23` say that a user is a Global Administrator and is not judged. Before, they said that it may be an emergency account. The Policy impact page (`Report-01`) no longer says that a user could probably pass an extra step, because report-only does not show that (Microsoft Learn). The results do not change.
- **Per-user MFA for guests:** `Foundation-04` now also judges enabled guests, not only members. **Expect different results** when a guest still uses legacy per-user MFA. The run takes one call more per enabled guest.
- `Foundation-12` no longer counts a policy for users as cover for an app that a policy for workload identities or accounts of agents excludes, also when the policy names single accounts of agents. Two policies with the same guest types, or with the same excluded guests, now count as the same users. An exclusion that removes nobody the first policy applies to no longer makes a difference. **Expect different results** when you have such policies.
- **Tenants without Entra ID P1:** `Foundation-03` with security defaults on, and `Foundation-04`, are Skipped and no longer advise to turn off security defaults or per-user MFA, because Conditional Access cannot replace them there. When security defaults are off in such a tenant, `Foundation-03` says how to turn them on.
- `Foundation-01` counts agent risk as a condition that needs Entra ID P2 (Microsoft Learn), and no longer fails without Intune on a policy that also accepts another control, such as MFA. **Expect different results** when you have such a policy.
- `Foundation-05` is Passed when no policy uses a group. `Foundation-15` says so when no policy uses an authentication context or terms of use, names a context that is in use but not published, and names the right permission when a list cannot be read.
- `Foundation-07` no longer counts an exclusion of only guests or of only the roles for directory synchronization. **Expect different results** when a policy for all users has only such an exclusion.
- `Foundation-10` judges only Microsoft-managed policies that are on. What is not known about one in report-only is a fact.
- `Foundation-12` no longer calls an exclusion that Microsoft Learn asks for a gap, such as the Microsoft Store app next to a compliant device. In the MFA baseline for all users it stays a gap, unless another policy is a complete MFA baseline.
- `Foundation-14` is Review required when an application filter leaves apps out or a policy excludes all agent resources, because a policy does not say which apps those are. It no longer counts a policy that is off.

#### Identity

- `Identity-10`: the steps no longer remove a whole group from the exclusion of a blocking policy when the group also holds other accounts, such as an emergency account. A policy for only an authentication context, a user action or legacy clients no longer counts as an own policy, unless every policy that leaves the administrator out has that same scope. Without configured emergency accounts, the result also names a Global Administrator in an excluded group, who was only in the raw data when other administrators failed.
- `Identity-14`: the default cross-tenant setting is judged too. **Expect different results**: Failed when it trusts the MFA of every organization, with or without partners, and Investigate when it trusts only their devices.
- `Identity-06`: groups nested in an excluded group count at every depth, because their members skip the policy too. **Expect different results**: Failed when a nested group has fewer than two owners.
- `Identity-02`, `Identity-03` and `Identity-04` still judge the users when `signInActivity` cannot be read, for example without Entra ID P1; only the activity column says Not read. `Identity-01` no longer reads it. **Expect different results** in such a tenant, where they were Skipped.
- `Identity-26` no longer carries the tag CIS 5.2.2.13, which is about the sessions of every user and not of guests.
- `Identity-14` and `Identity-16` judge the setting also without guests, because it counts for the next guest.
- `Identity-11` checks that the policy behind an authentication context applies to every enabled user who is eligible for the role. **Expect different results**: it is Failed when a policy leaves an eligible user out, also when it includes only the role that is being activated, because the user does not hold that role yet (Microsoft Learn). A policy that excludes that role no longer counts as excluding its eligible users, and a role for which PIM itself requires MFA no longer fails on the policy. A policy with a condition, such as a location, applies only when that condition is met, so it no longer counts on its own. Several policies can cover every activation together, such as MFA from trusted locations and a block from all others. A policy that blocks the context counts as enforcing it. When the user left out is a configured emergency account, the result says to keep it outside the policy and to remove the eligible assignment.
- `Identity-22` reads the locations of a policy. **Expect different results**: a policy for only some locations, or one that leaves out a named location that is not marked as trusted, no longer counts. Microsoft's template includes any location and leaves out only the trusted ones. Policies for different locations count together when they leave no untrusted location open. A policy that lets people choose between MFA and a managed device now counts, and one that also accepts terms of use or a custom control does not.
- `Identity-05` no longer counts a role that the sync account holds only on an administrative unit as a reason that a policy includes it, and now does count a role it holds through a group.
- `Identity-08` says that a public group in a restricted management administrative unit fails because it is public. The verdict is the same.
- `Identity-13` judges more than whether the three policy actions have an authentication context. **Expect different results**: it is Failed when the context has no working policy, one that is on and asks for extra verification (a passwordless or phishing-resistant strength, a sign-in frequency shorter than 90 days, a managed device or a block), or when that policy does not cover everyone who can perform the action. The three actions that change the authentication context of a protected action are judged too (Zero Trust Assessment test 21964, Microsoft Learn).
- `Identity-12` counts an access review only when it covers all users with an active and with an eligible assignment. **Expect different results** when a review covers only inactive users, guests, service principals or one kind of assignment (Microsoft Learn).
- **External members:** `Identity-03` no longer counts external members, because they can do MFA in their own organization when you trust that (Microsoft Learn), and is Passed when no other member is in scope. `Identity-04` leaves out one that a policy excludes by guest type, and `Identity-14` counts external members like guests. **Expect different results** when you use cross-tenant synchronization.
- `Identity-14` shows when a partner organization has no trust setting of its own and follows the default setting. It no longer calls such a partner not trusted.
- **Service principals:** `Identity-10` no longer fails on a service principal in an excluded group, because policies for users do not apply to it (Microsoft Learn), and `Identity-19` names a permanent service principal instead of counting it. When an excluded group has a policy of its own and holds only accounts that should not be excluded, the steps of `Identity-10` leave the group as it is. They no longer end an exclusion from a policy that blocks, because that shuts the administrators out.
- `Identity-02`, `Identity-04` and `Auth-09` also recognize names such as svc_backup, svcsql and test1, no longer look at the domain of a name, and leave out the user accounts of agents. **Expect different results** when you have such accounts.
- `Identity-11` finds the 14 roles by their template id and says Entra ID P2 or Entra ID Governance, as `Identity-19` does.
- `Identity-20` reads a trust value that a partner does not set as the default setting (Microsoft Learn).
- `Identity-07` and `Identity-08` no longer see a group with assigned members as dynamic because its old rule is still there.
- `Identity-14`, `Identity-15`, `Identity-16`, `Auth-09` and `Auth-14` work without Entra ID P1 and `AuditLog.Read.All`, because they do not use the last sign-in of a user.
- `Identity-03` and `Auth-13`: the step to disable unused accounts says never to disable an emergency account, because it rarely signs in.
- `Identity-21` and `Identity-23` no longer show a policy that excludes these external users, or is only for other types of external users, as one that counts, and `Identity-21` says when guests fall under an authentication strength. `Identity-15` keeps the built-in identity providers apart from the ones you added.
- `Identity-07` also reads a dynamic group that is nested in a group a policy uses. **Expect different results** when such a group is paused or failed. Members that cannot be read give Review required.
- `Identity-08` also judges groups nested in a used group, shown as "Name (in Parent)". **Expect different results** when such a group is not role-assignable and not in a restricted unit.
- `Identity-10` gives Investigate instead of Failed for an administrator left out of a policy when every such policy blocks, or when an own policy that is on includes them by user, group or role and has a grant control. The result names the policies. **Expect different results** in that case.
- `Identity-13` also counts people who are eligible for a role in PIM, marked "(eligible)", and needs them covered in every combination of roles they can activate. **Expect different results** when an eligible holder is not covered.
- `Identity-14` judges a partner without its own trust setting on the default, shown as "Yes (default)" or "No (default)". It can be accepted like any other. **Expect different results** when the default accepts such claims.
- `Identity-15` lists the federations with SAML or WS-Fed, with name, protocol and domains. It needs `Domain.Read.All` for that.
- `Identity-23` treats B2B direct connect as no gap when the cross-tenant settings close it in the default and for every partner. It is Review required when that is not known and nothing else fails.

#### Authentication

- `Auth-12`: an account with the role Directory Synchronization Accounts and another role is an administrator and is judged. It was left out without a word. **Expect different results** when you have such an account. `Auth-11` and the Registration & methods page count it too.
- `Auth-12`: the user account of an agent with a role no longer makes the result Investigate. It is named, and the new `Identity-29` judges the privileged roles of agents.
- `Auth-19`: a blocked administrator with an active role is judged too.
- `Auth-08` reads the targeted method from the include targets, `Condition-02` counts only who the policies include, and `Device-03`, `Device-14` and `Identity-23` say what was and was not measured.
- `Auth-08` and the End users wave: a campaign that Microsoft manages no longer keeps the wave open, and the condition that the registration path is open is confirmed by a person.
- `Auth-11`, `Auth-12` and `Auth-13` know the report methods `securityQuestion` and `qrCode`; neither is MFA.
- `Auth-13` and `Identity-03`: a registered external MFA method counts as MFA. The registration report leaves it out (Microsoft Learn), so the pack reads it per user, only for users who would otherwise be judged unable to do MFA, and only when an external method is on in the methods policy. External MFA satisfies no authentication strength, also not the built-in MFA strength. The method counts only when its configuration is on and targets the user, also through a nested group. A read error on one user leaves only that user open. `Auth-13` also reads it for a user whose other method is uncertain, and in `Identity-03` it no longer hides a group that could not be read.
- `Auth-08` lists the settings of the registration campaign and gives no verdict. Microsoft Learn gives no norm for the number of snoozes.
- `Auth-15`: the rows show how many users `isSsprEnabled` allows to reset their password. The check reads that one value from the registration report; the verdict stays Investigate.
- `Auth-07`: the Not proven text says that use of external MFA is not measured.
- `Auth-04` and the Registration and methods page show a QR code in a custom authentication strength by its name.
- Authentication method checks no longer call Windows Hello for Business or a multifactor certificate unusable, ask a person while legacy MFA settings still count, and `Auth-12` is Passed when there is no administrator to judge.
- `Auth-06` names a sign-in value that the pack does not know, and then does not call a method unused.
- `Auth-06` says that hardware and software OATH cannot be told apart in the sign-in log, instead of showing hardware OATH as unused.
- `Auth-06` names the methods that nobody registered. It no longer asks about email and Temporary Access Pass, which people do not use for a normal sign-in.
- `Auth-07` no longer counts a password alone, or a certificate that your tenant treats as one factor, as a method that fits an authentication strength. **Expect different results** when people sign in with only a password or with such a certificate. A method or sign-in value that the pack does not know is named in the result, and `Auth-13` is then Review required.
- **Not in the registration report:** `Auth-13` is Review required when an enabled member has no row in the report. It passed without saying so.
- **Registered but not allowed:** `Auth-13` fails a user whose registered methods are all turned off or not allowed for them. **Expect different results** when you turned off a method that people still have, such as SMS. `Auth-11` and `Auth-12` name these users.
- `Auth-12` no longer waits for a registration row of a disabled administrator, because the report of Microsoft leaves out disabled accounts.
- `Auth-16` is Skipped in a tenant without Entra ID P1 that has no custom banned password list, because the list needs that license (Microsoft Learn).
- `Auth-10` no longer counts a nested group itself as a member. **Expect different results** when a nested group is empty.
- `Auth-01`, `Auth-05` and the Registration & methods page show external MFA with its name.

#### Conditions and sessions

- `Condition-02`: the policies that are on count together per user, as `Condition-07` does. A policy for one group covers only that group; two policies that together reach every user pass, and a user that no block reaches is Failed. Excluded users and groups are only named. Excluded guests of named organisations do not change the verdict either. When everyone the policies include is also excluded, the block reaches nobody and the check is Failed. The result says how many users the policies reach.
- `Condition-10`: policies count together per user and per legacy client type, as `Condition-07` does. A user that no block reaches, for example because an excluded group leaves the user out of the only block, is Failed. Emergency accounts and Directory Synchronization Accounts are left out. A block for one group counts for the users of that group. The check no longer reads sign-ins: `Condition-09` judges legacy sign-ins.
- `Condition-03` also asks for a browser session that is never persistent, for every administrator (CIS 5.2.2.4). **Expect different results**: a policy with only a sign-in frequency is Failed; it was Passed with a remark.
- `Condition-15` counts a sign-in frequency for browsers and one for apps together.
- `Condition-17`: a confirmation does not count while a user has no restriction at all.
- `Condition-15`: a session policy that excludes Exchange Online, SharePoint Online, Teams or the Office 365 app group does not count, the same as `Condition-16` treats an excluded app. Other excluded apps keep the note.
- `Condition-13`, and `Condition-10` when a block misses resources or a client type: the steps ask for a new policy that starts in Report-only, instead of widening a policy that is on.
- `Condition-07` says in its conclusion when a counted policy excludes applications. `Auth-19` and `Foundation-17` say that administrators who are only eligible for a role are not counted.
- `Condition-01` judges one question. **Expect different results**: it is Passed when at least one named location with IP ranges is marked as trusted, and Failed when none is.
- `Condition-20` can be confirmed in `CAInventory.ManualConfirmations`, and is then Passed.
- `Condition-07` no longer says that an open authentication transfer is fine. `Condition-13` checks it.

#### Devices

- `Device-11` asks a human when a user is reached only by an app protection assignment with a device filter, also when another assignment of the same policy has no filter. The table names these users. Two policies with the same name count as two.
- `Device-03` tests the user of the device against each policy: a policy for users does not block a device of a user outside its scope; a device without a user is not proven to be blocked.
- `Device-11` reads app protection assignments from beta, which return the device filter. When a user is reached only by a filtered policy, the result is Investigate with the policy names, not Passed.
- `Device-03`: a device whose user falls outside the policies for its platform no longer reads "No policy for this platform".
- `Device-11` no longer lets a group or role that cannot be read hide a proven gap. **Expect different results**: it is Failed when a user is certainly in scope and certainly not covered, and says what was not checked. It now also counts the guests that a policy includes by guest type, so a policy with uncovered guests no longer passes. A policy without an enabled user in scope is left out.
- `Device-04`, `Device-11`, `Identity-20` and `Identity-24` no longer count a policy that also accepts terms of use or a custom control instead of the device or app control. **Expect different results**: such a policy no longer gives Failed. They also no longer say that a report-only policy of your target set stops people now.
- `Device-02` lists devices with another operating system, such as Linux, as not checked, and no longer says that every platform has a policy.
- `Device-03` no longer fails on a policy that also accepts a custom control. It now does count a policy that chooses its applications with a filter. **Expect different results** when you have such a policy.
- `Device-09` no longer counts a policy that does not reach iOS or Android. **Expect different results**: a policy for only Windows no longer gives Failed. `Device-11` shows such a policy as not counted. `Device-04`, `Device-09`, `Device-11`, `Identity-20` and `Identity-24` say so when a policy applies to only part of the sign-ins, for example at high risk.
- `Device-04` keeps a proven gap as Failed when the policy also includes Linux. Linux itself is still not judged: the result names it. The same now goes for Windows Phone, which the check took for Windows. **Expect different results** with a policy that names Windows Phone.
- `Device-03` follows the device filter of a policy: a device that the filter leaves out is not blocked. **Expect different results** when you use one: it is Investigate when only a filter with another rule decides, and the result shows the rule.
- `Device-02` and `Device-04` no longer say that every device without a compliance policy is blocked. One Intune setting decides whether such a device is blocked or gets in unchecked, and `Device-05` judges it.
- `Device-07` is Passed when nobody may register or join a device, and Review required when Graph returns no device limit.
- `Device-09` is Review required when one of the policies could not be judged and the others are fine.
- `Device-08` shows tvOS and visionOS, and names the platforms it judges.
- `Device-09` judges iOS and Android apart. **Expect different results**: an app protection policy for iOS does not help a policy that also covers Android.
- `Device-10` also reads the machine risk score of a compliance policy for Android, iOS and macOS, which only Microsoft Defender for Endpoint gives (Microsoft Learn). **Expect different results** when a policy asks for it and the Defender connector is not on for that platform. For Windows it uses that name too. A policy that only excludes groups no longer counts as assigned.
- `Device-11` counts a user without a license with Microsoft Intune as not covered, because app protection does not work for them (Microsoft Learn). **Expect different results** when you have such users. The result names them.
- `Device-12` names the platforms that every policy leaves open, and apart from them the ones that are open for only part of the users.

#### Emergency accounts

- `Emergency-07`: for an account that the registration report does not list, the steps name the cause: the account is off, or the report runs behind.
- `Emergency-09`: an emergency account on `.onmicrosoft.us` (US Government) passes; it was Failed.
- `Emergency-02` no longer judges the role of an emergency account; `Emergency-08` does.
- `Emergency-08` in a tenant without Entra ID P2 or Governance points to **Roles & admins** instead of PIM, and no longer speaks of a PIM activation.
- `Emergency-01` and `-08` count Global Administrator held through a group, and so does the list of possible emergency accounts that other checks use when none are configured. **Expect different results**: in a tenant with PIM, `Emergency-08` gives Investigate for it, because the membership can be temporary.
- `Emergency-08` is Review required without a configured emergency account.
- `Emergency-04` is Review required, not Failed, when only a group inside a group decides, or when Microsoft manages the campaign and picks the users. Microsoft Learn does not say what happens then.
- **Emergency accounts:** **Expect different results**. `Emergency-05` asks for an interactive attempt and a successful sign-in, both in the last 90 days, because a failed attempt also sets the date of the last interactive sign-in. It always uses the 90 days of Microsoft Learn and no longer follows `CAInventory.LookbackDays`. `Emergency-02` fails for an external account, and `Emergency-01` no longer counts one as a possible emergency account. Roles that cannot be read no longer hide a proven gap in `Emergency-01`. `Emergency-06` also asks for an alert on every sign-in of an emergency account.

#### Evidence and governance

- `Govern-04`: the end of SMS and voice on 1 February 2027 now has a related check that judges, `Auth-21`. Until now it only named checks that list.
- `Evidence-07` gives a factual result. **Expect different results**: it is Failed when a user has high risk that is still open or is confirmed compromised (Zero Trust Assessment test 21861, Microsoft Learn), where it was Investigate. Users with only medium or low risk, and deleted accounts, are listed and no longer decide the result. A user whom an administrator confirmed safe no longer counts. When Graph returns no usable risk state or level, the check is Review required, unless another user already proves the gap. The title is now "No user with open high risk".
- `Evidence-09` measures coverage for high user risk and for medium and high sign-in risk, on all resources. **Expect different results**: it is Failed when medium sign-in risk, a resource, a platform or a location is left open, or when a user who has to remediate is also blocked at high user risk (Microsoft Learn, CIS 5.2.2.6 and 5.2.2.7).
- `Govern-01` also lists applications that a policy leaves out with a filter, and Office 365. They do not change the result.
- `Govern-04` no longer waits for a check that only lists facts. When a Microsoft change has no other related check, such as the end of SMS and voice, it counts that change apart and names the checks whose facts you read yourself.

#### Texts and layout

- More settings now change a verdict or text: CAE Disable with conditions, token protection for the browser only, legacy sign-ins when the interactive log is empty, a browser-only device policy for web sessions, unknown risk and policy results, and a workspace without sign-in logs.
- **Shorter result pages:** the Finding tab gives the conclusion in one or two sentences, then tables that show which policies count and which users, methods or devices it is about, and the raw data under it. The How to fix tab shows only the steps for the cause that was found, with the names from your tenant. When a check could not measure, it says what is missing and how to arrange it. The rules of each check (what counts, how to read the result, what it needs and what it does not prove) moved to its own page in [docs/checks](https://github.com/0125joel/CAInventory/tree/main/docs/checks), linked from the result. No verdict or test ID changes by it.
- **Titles name the result you want.** Titles that named the problem looked wrong next to Passed. For example, `Condition-05` "Resilience defaults disabled" is now "Resilience defaults stay on", and `Foundation-05` "CA references a non-existent group" is now "Every group used in a CA policy exists". The test IDs are the same. If you compare or filter results on the title, use the ID instead.
- **Clearer explanations:** several texts said something the check does not measure, or used internal words. `Identity-05` no longer says that a policy restricts sign-in, because the check does not look at the grant controls. `Condition-04` says that only the users of the policies are protected, because a pilot group is enough to pass. No verdict changes by it.
- **Steps that could not be done:** `Identity-24` and `Device-11` replace a policy that asks for an approved client app, which can only be turned off or deleted since June 30, 2026 (Microsoft Learn). `Identity-09` points to **Roles & admins** in a tenant without Privileged Identity Management.
- Texts: `Auth-03` names excluded groups, `Auth-17` names the other default in Azure US Government, and `Auth-18` names the setting that Microsoft recommends when AD FS does the MFA.

## 0.3.6

The checks on directory roles now also work in a tenant without Entra ID P2 or Governance. **Expect different results after this update** in such a tenant: role checks that were Skipped now give a result. No new permissions.

### Fixed

- **Tenants without Entra ID P2 or Governance:** checks and report pages that need role holders now read the plain role assignments. They asked PIM, which needs one of those licenses. Groups of a partner tenant (GDAP) are left out, as they are with PIM. When the licenses cannot be read, or Graph returns none, PIM is still used.
- **Deprecated roles:** a role that Graph leaves out of its list, such as AdHoc License Administrator, no longer stops every role check when something still holds it. `Identity-25` counts it when Microsoft labels it as privileged.
- **Agent identities:** one with a directory role no longer stops the checks that count role holders. It is left out, like any other application.

### Changed

- **Ended licenses:** a suspended, deleted or locked out subscription no longer counts as a license. The grace period still counts. This can change `Foundation-01` and the checks that need Entra ID P1, P2 or Intune.
- **User accounts of agents:** the checks that measure which users a policy covers leave them out, because policies for all users or for groups do not apply to them. The same goes for `Device-11`, `Identity-03`, `Identity-04`, `Identity-05`, `Auth-11`, `Auth-13` and the Registration & methods page.
- **`Auth-12`** gives Investigate when the user account of an agent holds a directory role, and names the account and the role. An administrator with a proven gap still gives Failed, and one that could not be checked Skipped.

## 0.3.5

Emergency accounts and administrators are now judged by Microsoft's own list of phishing-resistant methods, and gaps in Log Analytics no longer hide sign-ins. **Expect different results after this update**, mainly for `Emergency-07`, `Auth-06`, `Auth-07`, `Auth-12`, `Condition-09` to `Condition-11`, `Evidence-09` and the Rollout waves page.

No new permissions. `Auth-12` now also uses `UserAuthMethod-Passkey.Read.All`, which 0.3.4 added for `Emergency-07`.

### Added

- `Identity-25` Guests with a privileged role: fails when a user of type Guest holds a role that Microsoft labels as privileged, active or eligible, directly or through a group. The home organization of a guest decides how that account is protected (Zero Trust Assessment test 22128). External members with such a role are listed and do not fail the check. The pack now has 107 checks.
- `CAInventory.ImpactGraphOnly`: set it to `true` to read all non-interactive sign-ins on the Policy impact page from Graph and skip Log Analytics. Use it when every sign-in must count, for example just before a policy goes On. In a busy tenant it can take more than an hour. Default `false`.
- `CAInventory.Trace`: set it to `true` to write a trace file for a slow or failing run, `test-results/CAInventory-trace-<UTC time>.log`. It holds every check, the Graph, Azure and Log Analytics reads and the main steps, with durations. Tokens are not written and user principal names are masked, but object IDs, workspace names and error messages can be in it, so read the file before you share it. Default `false`. See [Troubleshooting](docs/troubleshooting.md#trace-a-run).
- `docs/settings-flow.md`: diagrams that show what a run does with each setting.

### Changed

#### Phishing-resistant methods

- `Emergency-07` follows the built-in Phishing-resistant MFA strength. A passkey in Authenticator, a passkey on Windows, a synced passkey, Windows Hello for Business and Platform Credential for macOS now count, next to a FIDO2 security key and a multifactor certificate. A passkey without attestation counts too. An own security key or a certificate stays the advice for an emergency account.
- In `Emergency-07` and `Auth-12` a method counts only when the account can use it: the method is turned on, the account is in its target groups and not excluded, and the passkey profiles and key restrictions (AAGUID) allow the passkey. The result names what stands in the way.
- `Auth-12` can therefore fail where it passed before, for example for an administrator with only a single-factor certificate. When no administrator has a proven gap, it gives Skipped if the methods of an administrator cannot be read, and Investigate if a method value is unknown or certificate rules decide per certificate.
- `Auth-12` tells an administrator from another organization (B2B guest or member) apart. Such an account cannot register a passkey in your tenant, so the result advises to remove the role or to give the person an account in your tenant. It also shows whether you trust the MFA of the home tenant. The check fails even with that trust, because the methods in the home tenant cannot be read. An enabled external administrator without a registration row now gives Failed instead of Skipped.
- `Auth-11`, the Registration & methods page and the Rollout waves page use the same rule. A method that cannot be established shows as unknown, not as a gap. Key restrictions are checked for emergency accounts and administrators only.

#### Rollout waves

- The admin wave follows `Auth-12`. The page could show Ready while `Auth-12` gave Failed or Skipped, because its user list left out guest administrators and administrators without a registration row. An administrator without a phishing-resistant method now shows as Gap instead of Review required.
- An inventory check no longer keeps a wave closed. `Auth-01` and `Auth-11` have given no verdict since 0.3.4, so the admin and end user waves could not open. They now count only when they could not be read. A condition with only an inventory check asks for your confirmation.

#### Gaps in Log Analytics

- **What counts as a gap:** a silent period in which Graph does have a non-interactive sign-in, for example after the daily cap was reached. When Graph has none, the period was only quiet. When Graph cannot answer, it stays a gap. The first 24 hours after the export to the workspace started count as incomplete too; that is a margin of the pack, not a Microsoft figure.
- **Policy impact** keeps Log Analytics as the base and reads the gaps from Graph, with the half hour before and the three hours after, and always the last two hours. Before, one gap sent the whole window to Graph, which could take more than an hour. That now happens only when Log Analytics cannot serve as the base, for example when its table keeps fewer days than the window. The page names the periods and the daily cap times. When a period cannot be read, it shows the read error instead of a partial count.
- `Auth-05`, `Auth-06`, `Auth-07` and the Registration & methods page read the interactive sign-ins of a gap from Graph, as far back as Graph keeps them (30 days with Entra ID P1, 7 days without), and name the periods.
- `Auth-06` gives Skipped when a method looks unused, but sign-ins are missing that Graph could not supply.
- `Auth-07` could give Passed while sign-ins were missing. It now gives Skipped when recent sign-ins are missing and Graph could not supply them. When only older sign-ins are missing, it passes over the days that Graph keeps and says so.

#### Legacy authentication

- `Condition-09` and `Condition-10` ask Graph only for the legacy clients in the non-interactive log. They read every non-interactive sign-in before, which could take more than an hour in a busy tenant. They no longer use Log Analytics.
- An empty non-interactive log is not a pass. `Condition-09` and `Condition-10` then give Skipped, unless the interactive log already decides the verdict.
- `Condition-11` reads the same sign-ins as `Condition-09`, so it no longer needs Log Analytics. It also breaks down legacy use that is only in the non-interactive log.

#### Per check

- `Evidence-04` names the diagnostic setting that sends logs to a destination that no longer exists, so you can see which one to repair or remove. The verdict does not change.
- `Evidence-09` gives Skipped without Entra ID P2. It gave Failed in a tenant that cannot use risk-based policies. `Foundation-01` still fails when a policy uses risk without P2.

#### Reading and speed

- Method usage, method registration, the log window and group members are read once per run and shared by the checks and the report.
- A failed read holds for the run: later checks that need the same data get the same error without a new attempt. After a temporary failure of the policy list, every check that reads it gives Investigate. Run the pack again to retry.
- A Log Analytics query that times out (504) is split at once instead of repeated first.

### Fixed

- The description of `CAInventory.ManualConfirmations` in the manifest named three of the six checks that use it. It now also names `Auth-09`, `Identity-02` and `Identity-04`.

## 0.3.4

A check now passes only when it tested something. **Expect different results after this update.** Your tenant did not change; the verdicts did.

**New permission:** `UserAuthMethod-Passkey.Read.All` (for `Emergency-07`). Grant it to your Maester app before you run this version.

### Added

- `Identity-24` App protection or approved client app required from external users: fails when an enabled policy requires an approved client app or an app protection policy from B2B collaboration guests or members. Microsoft does not support these controls for B2B users, because only their home tenant can manage their device, so such a policy blocks them. The pack now has 106 checks.

### Changed

#### A pass must be earned

- **Inventory checks give no verdict.** `Auth-01`, `Auth-04`, `Auth-05`, `Auth-11`, `Auth-14`, `Device-01`, `Evidence-01`, `Evidence-03`, `Evidence-08`, `Foundation-02`, `Foundation-13`, `Identity-01`, `Identity-15` and `Identity-17` record facts for context and test nothing. They gave Passed; they now give Skipped with the reason "Inventory, not a control." and keep their table. They no longer count toward the pass rate. `Foundation-06` without a target set is an inventory too.
- **No users in scope is not a pass.** A check that measures policy coverage per user gave Passed when no user was in scope. It now gives Skipped and says why, also when the users could not be read. This affects `Auth-19`, `Condition-03`, `Condition-07`, `Device-07`, `Device-12`, `Evidence-09`, `Foundation-09`, `Foundation-16`, `Foundation-17`, `Identity-21`, `Identity-22` and `Identity-23`.
- **No relevant policy is not a pass.** `Device-04`, `Device-10` and `Device-11` gave Passed when no enabled policy required the control they compare. They now give Skipped.
- **Name patterns prove nothing on their own.** `Auth-09`, `Identity-02` and `Identity-04` look for service, shared or test accounts by name. When no name matched they gave Passed; they now give Investigate until a person confirms it in `CAInventory.ManualConfirmations` (valid 365 days).

#### Legacy authentication

- `Condition-09` and `Condition-10` also read the non-interactive sign-ins (window `CAInventory.ImpactLookbackDays`, default 14), as Microsoft Learn asks when you look for legacy authentication. Legacy use in either log fails `Condition-09`. When the non-interactive sign-ins cannot be read, both checks give Skipped instead of Passed.
- Both checks say whether the non-interactive sign-ins came from Log Analytics or from Graph, and why Log Analytics was not used. Graph is much slower in a large tenant; connect Azure so the pack can use the workspace.
- `Condition-11` is a breakdown of the legacy use that `Condition-09` finds. It gave Passed when it found legacy use; it now gives Skipped with the reason "Breakdown only, verdict in Condition-09." and keeps its table.

#### Per check

- `Auth-06`: a method that is on, registered and not used in the window gave Passed; it now gives Investigate, so a person decides whether it can be turned off.
- `Auth-08`: a campaign managed by Microsoft, or one where Graph does not return whether registration is required after the snoozes, gives Skipped instead of Passed.
- `Auth-12` also checks guest administrators, and gives Skipped when an administrator has no row in the registration report.
- `Device-07`: a device limit above 10 fails even when the user coverage cannot be measured. Before, a coverage result of Skipped hid the proven limit.
- `Device-08` reads the enrollment restrictions from the beta API. Version 1.0 does not return the Android Enterprise restriction, so the check was always Skipped.
- `Device-11`: users in an app protection migration without protection fail the check. A policy's guest or external user exclusion is decided per user, so the check gives Investigate only when the exclusion names specific external tenants.
- `Emergency-07` counts only a FIDO2 security key and a certificate that counts as multifactor, as Microsoft recommends for emergency accounts. Windows Hello for Business, Platform Credential, synced passkeys and passkeys in Authenticator or Windows Hello no longer count. Microsoft's own classification in the registration report decides which kind of passkey an account has, so the pack keeps no list of authenticator IDs. A security key counts only when every device-bound key is attested, and gives Investigate when one is not, because without attestation no attribute of a passkey is guaranteed. When the report has values the pack does not know, the check gives Investigate and names them. When the FIDO2 methods cannot be read, it gives Skipped.
- `Evidence-02` counts only successful sign-ins and fails when an enforced Conditional Access policy did not apply to one of them. Results of report-only policies and of policies skipped by an all-apps exclusion do not count as coverage. Sign-ins whose policy result is not returned give Skipped.
- `Evidence-04` reads each destination of a diagnostic setting in Azure Resource Manager. A destination that no longer exists fails the check; one that cannot be read gives Skipped.
- `Evidence-09` measures the user and sign-in risk policies per user. External users (B2B guests and B2B members) are left out, because Microsoft advises excluding them from risk policies: their user risk cannot be remediated in your tenant.
- `Foundation-06` with a target set passes when every policy in the set is on, and fails when none matches the set.
- `Foundation-10` recognizes a Microsoft-managed policy only by the `Microsoft-managed:` name prefix. Policies named like Baseline security mode policies no longer count, because an administrator creates those and Microsoft does not switch them on.
- `Govern-04` gives Investigate when `config/lifecycle-dates.json` has no review date (`reviewedOn`) or one older than 180 days, because newer Microsoft dates may be missing. A related check that failed still fails the check.
- `Identity-06`: a group with fewer than two owners fails. When Graph does not return the owners, the check gives Skipped.
- `Identity-07`: a group in use whose last processing status is not Succeeded gives Skipped instead of Passed.
- `Identity-09` gives Skipped when the type of an assigned principal is not returned and fewer than five users are counted.
- `Identity-12` follows CIS 5.3.3: each of six privileged roles (Global, Exchange, SharePoint, Teams, Security and Privileged Role Administrator) needs an access review that repeats at least monthly and has no end date.
- `Identity-15` still shows the guest count and cross-tenant trust when the identity providers cannot be read, and names why. A read error in this inventory check is Skipped, not Investigate.
- `Identity-19` also counts eligible Global Administrator assignments. When none can be read it gives Skipped.
- `Identity-20` counts external users (B2B collaboration guests and members) through every route a device policy reaches them, and judges the cross-tenant trust per device control. Internal guests no longer count. A group or role that cannot be read gives Skipped.

#### Reading and speed

- The active holders of directory roles are read in one Graph call per run instead of one call per role. In a tenant whose policies target every administrator role, checks such as `Condition-03` no longer make about a hundred calls in a row, which made them slow and could hit throttling.
- Log Analytics queries ask the workspace which tables the account may read. When a table the query uses is denied, the read counts as failed instead of complete: the check gives Skipped, and the non-interactive sign-in read falls back to Graph. Log Analytics otherwise leaves such a table out without an error.

## 0.3.3

The sign-in log is condensed while it is read, so it takes much less memory and time. Results are more often a fact (Passed, Failed or Skipped) and less often Investigate: where Microsoft Learn, Microsoft's Zero Trust Assessment or the CIS Microsoft 365 Foundations Benchmark decides, the check now follows it.

**Expect different results after this update.** Your tenant did not change; the verdicts did. A check that cannot read its data now gives Skipped with the reason, not Investigate. Five checks change verdict the same way across the live tenants we compared with 0.3.1: `Evidence-04` now fails where it passed, `Govern-04` and `Identity-03` now fail where they gave Investigate, and `Foundation-12` and `Govern-01` now pass where they gave Investigate. Other checks change only in some tenants, depending on their configuration. Compare the report of this version with your previous one to see which checks changed in your tenant.

- Validated with `Test-MtPack` (valid, `Low` risk), the local Pester regression suite, two independent reviews of the sign-in changes, and end-to-end runs against live tenants. On the tenants that ran both versions, the number of Investigate results dropped from 37 to 10.

### Added

- `docs/test-sources.md`: for every check, its purpose and the source that decides it (Microsoft best practice, then Zero Trust, then CIS).
- `CAInventory.AcceptedFindings`: accept one object for one check with the date of your decision, as `TestId|object=yyyy-MM-dd`. Valid for 365 days, because CIS asks to review exceptions every year. The checks that read it, with the object:
  - `Auth-09`, `Identity-02` and `Identity-04`: an account (user id or user principal name) whose name looks like a service or shared account.
  - `Auth-18`: a federated domain.
  - `Device-08`: a platform.
  - `Foundation-12`: an excluded application (app id or name).
  - `Govern-01`: an excluded user, group or role (id or name).
  - `Identity-14`: a partner organization (tenant id).

  An accepted object stays in the table and is marked. An entry with a wrong form, a future date or an old date does not count and is named in the result.
- New check `Auth-20`: administrators are blocked from using self-service password reset (`allowedToUseSSPR` on the authorization policy, Microsoft Learn, Administrator reset policy differences). Zero Trust Assessment 21842 asks for the same setting. The check reads the same policy as `Identity-16`, so it needs no new permission. No CIS control covers this setting, and no ATT&CK technique is tagged.

### Fixed

- `Evidence-02` gave Investigate for the whole tenant when one sign-in had a Conditional Access value it did not know. It now reports the gaps that the other sign-ins prove, and names the unknown value. It also judges every sign-in on its own: an app with one evaluated sign-in used to hide other sign-ins that no policy evaluated.
- `Evidence-02` no longer counts sign-ins to Windows itself as a coverage gap, because Conditional Access does not apply to them.
- Every sign-in was kept with the result of every policy as separate objects, and a run was seen to use more than 30 GB. Identical sign-ins are now counted together while reading, only the fields the pack uses are kept, and equal values are stored once. With made-up sign-ins the checks and the Policy impact page were verified to give the same results as before this change. Memory still grows with the number of different sign-ins, about 3 KB each.
- When the workspace in the Entra diagnostic settings was deleted or could not be read, the Policy impact page said that no workspace was selected. It now gives the real reason, and an `HTTP 404` from Azure is explained.
- `Auth-05`, `Auth-06`, `Auth-07`, `Evidence-05` and `Evidence-06` were Skipped when the Entra diagnostic settings pointed to a workspace that was deleted. That workspace is now treated as absent, so the sign-in log from Graph is used and the result names the workspace that is gone.
- `CAInventory.TargetPolicyInclude` or `CAInventory.TargetPolicyExclude` set to an empty text instead of a list gave an error. An empty text now means the setting is not set.
- `Condition-10` no longer counts a block that another condition narrows. A policy that blocks only the device code flow, or only outside trusted locations, used to pass the check.
- `Identity-05` counts only policies that include the synchronization account. Policies for guests or for other groups were listed as not excluding it.
- `Device-04` no longer stops at a policy that excludes the Linux platform.

### Changed

- `Device-03` counts a Conditional Access policy as blocking a non-compliant device only when its target is Resources (formerly cloud apps). Before, a policy that targets an authentication context (for example Phish-resistant and SIF) or user actions also counted, so a non-compliant device could be reported as blocked by a policy that does not reach it. Basis: Microsoft Graph conditionalAccessApplications properties (includeApplications, includeAuthenticationContextClassReferences, includeUserActions), verified in GraphLens and Microsoft Learn.

- `Device-02` judges only the platforms on which Intune manages a device. Before, a platform without any managed device (for example iOS or macOS in a Windows-only tenant) failed for having no compliance policy, although a policy there protects no device. A platform with managed devices and no assigned policy still fails. A platform without managed devices is not judged, and the table shows the managed devices per platform. The check is Skipped when Intune manages no device on these four platforms. This departs from ZT 24541 for a platform without devices: that test fails a tenant without a Windows policy even with no Windows device. Device-04 is unchanged and still fails a compliant-device policy on a platform without a compliance policy, because such a grant also blocks unmanaged devices.

**All checks**

- **Target policy set in every check.** `CAInventory.TargetPolicyInclude` and `CAInventory.TargetPolicyExclude` now decide which policies every check judges, not only the report pages. Include means only these, Exclude means all others, and report-only policies in the set count as On. Until now the checks measured the tenant as it is, and on the Rollout waves page Include did not leave out other policies that were On. `Foundation-11` and `Evidence-02` still use every policy, and `Foundation-06` shows the real states of the set. Without a target set nothing changes.

- **Not measured is Skipped.** A check that could not read its data, or got incomplete data, gave Investigate. It is now Skipped with the reason, and with the missing permission when that is known (for example `Agreement.Read.All` for `Foundation-15`). An unexpected error in a check itself stays Investigate and says so.
- **A failed read never hides a proven gap.** These checks keep a gap that the data proves as Failed when another item could not be read, and say how many items they could not check: `Auth-18`, `Auth-19`, `Condition-03`, `Device-04`, `Device-08`, `Device-11`, `Emergency-01`, `Emergency-03`, `Emergency-05`, `Emergency-07`, `Evidence-04`, `Foundation-05`, `Foundation-10`, `Foundation-14`, `Foundation-15`, `Foundation-17`, `Govern-01`, `Identity-03`, `Identity-05`, `Identity-06`, `Identity-07`, `Identity-08`, `Identity-10`, `Identity-11` and `Identity-19`.
- **A target policy set is judged on its design.** A check that passes only because report-only policies count as On gave Investigate. It is now Passed, its first line starts with `By design`, and it names the policies to switch on. A check that passes because something is absent, such as `Condition-05` when no policy turns off resilience defaults, passes on the real states too and gets no such line. `Foundation-06` is Failed while a policy in the set is not on. A set that matches no policy, or holds only policies that are Off, gives Skipped instead of Investigate (`Foundation-06` is Failed; `Identity-07` judges all dynamic groups and is not skipped). An error in a check stays Investigate, also when the set matches no policy. `Device-09` and `Device-11` judge a policy the same in report-only and On.
- **Coverage per user without emergency accounts in the settings.** `Auth-19`, `Condition-03`, `Condition-07`, `Device-12`, `Foundation-09`, `-16`, `-17`, `Identity-21`, `-22` and `-23` gave Investigate on every uncovered user. They now fail, unless every uncovered user holds a permanent Global Administrator assignment: such a user may be an emergency account, so then the result is Skipped.
- **Data that Graph does not return** gives Skipped instead of Investigate in `Auth-01`, `Auth-13`, `Condition-10`, `Condition-11`, `Condition-12`, `Device-07`, `Device-09`, `Emergency-08`, `Evidence-01`, `Identity-07`, `Identity-09`, `Identity-17`, `Identity-18` and `Identity-19`.

**Sign-in log**

- Sign-ins from Graph are read as JSON and only new values are turned into objects. With 28,000 made-up sign-ins and 80 policies this took 5 seconds instead of 50 to 70, without the time Graph needs to answer.
- The raw sign-ins shown below a finding are condensed: one row per group of identical sign-ins, with `signIns`, `firstSeen` and `lastSeen`, and without the sign-in `id` and unused fields such as the city.
- After a successful read the sign-ins are kept for the whole Maester run (they were read again after 30 minutes, and kept for a next run within that time) and released after the report.

**Authentication methods**

- `Auth-03` fails unless Temporary Access Pass is on, targets all users and a code works only once. Zero Trust Assessment tests 21845 and 21846 decide.
- `Auth-05`, `Auth-06` and `Auth-07` are Skipped, and name the value, when the pack does not know a method or sign-in value. `Auth-06` passes and lists enabled methods that nobody used, because no norm asks to turn one off. `Auth-07` fails on a method in use that no strength allows.
- `Auth-08` passes a campaign managed by Microsoft (Microsoft Learn: Microsoft sets the method and the snoozes).
- `Auth-10` fails on a member who is only in a nested group of a targeted group, because Microsoft Learn does not document how the campaign treats them.
- `Auth-12` fails on an administrator without a phishing-resistant method. Users who are MFA-capable but not registered are listed and no longer give Investigate.
- `Auth-18` fails on a federated domain that does not reject MFA claims from the federation partner (Microsoft Learn, Migrate from federation to cloud authentication), unless you accepted the domain. It still judges the other domains when one cannot be read.

**Conditional Access**

- `Condition-01`: a trusted IP location is never a gap, and a policy on `AllTrusted` counts as a user of every trusted IP location. Microsoft Learn: ID Protection uses trusted locations without a policy. Zero Trust Assessment test 21865 and CIS 5.2.2.14 ask for a trusted location. An untrusted IP, country or other named location that no policy uses fails.
- `Condition-02` passes only when a policy that is on blocks all users and all resources by location (CIS 5.2.2.15, Level 2), and fails otherwise. A policy that excludes the Office 365 suite does not count, because that also excludes Exchange Online, SharePoint Online and Teams. When a counted policy excludes single applications, the result says so and points to `Foundation-12`. `Condition-07` and `Device-12` do the same.
- `Condition-03` judges every administrator: a sign-in frequency of at most 4 hours, or 24 hours without Entra ID P2 (Zero Trust Assessment test 21825, CIS 5.2.2.4), in a policy that is on, covers all resources and is not narrowed. Fails without any session control too.
- `Condition-04` needs token protection for Exchange Online, SharePoint Online and Teams together (Zero Trust Assessment test 21941, CIS 5.2.2.16), also when spread over several policies. A policy that includes Office 365 counts for the three apps, and one that excludes Office 365 for none of them.
- `Condition-05` passes with a note when only report-only or off policies disable resilience defaults.
- `Condition-06` fails when a policy that is on turns off Continuous Access Evaluation. Strict location enforcement passes, with a note. A mode the pack does not know is Skipped.
- `Condition-08` passes when every policy that uses the retired approved client app control also accepts an app protection policy (OR), and fails otherwise.
- `Condition-10` fails on a successful legacy sign-in after the last change of the blocking policy, and passes with a note on older ones. The date is the last change, not the moment the policy started to block, so sign-ins before it may have got past an earlier version. A policy counts for a legacy client type only when it applies to all resources without an excluded application (Microsoft's template). For Exchange ActiveSync a policy for Exchange Online also counts, because Microsoft Learn says it should be the only app. A block for only part of the resources is listed as such and fails.

**Devices**

- `Device-03` fails when a noncompliant device that was used in the last 30 days is on a platform where a policy requires a compliant device. The grace period does not count. There is no norm for this line; it is our own choice.
- `Device-06` fails when the compliance validity period is longer than 30 days, the Microsoft default.
- `Device-07` passes only when an enabled policy on the register or join devices user action requires MFA for every enabled user (Microsoft Learn, Require multifactor authentication for device registration: all users, emergency accounts excluded), the legacy setting is off and the limit is 10 devices or fewer (Microsoft Learn, Manage device identities; Zero Trust Assessment tests 21872 and 21837). A policy that covers only some users, or only part of the sign-ins, fails.
- `Device-08` follows CIS 4.2: the default restriction blocks personal devices on every platform. One blocked platform used to be enough.
- `Device-09` passes and lists app protection policies that are not assigned or have no apps, because they block nobody. A Conditional Access policy counts as requiring app protection only when the user cannot meet the grant another way (operator AND, or app protection is the only control). It fails only when no assigned app protection policy has deployed apps.
- `Device-11` looks up the active holders of a targeted role. A policy that still accepts an approved client app passes and is named. Disabled accounts are not counted as target, Linux is a known platform, and a platform that cannot be read in one policy no longer hides a gap in another. A user without a license is no longer reported as a missing property.

**Emergency access**

- `Emergency-01` fails when a configured emergency account does not exist in the tenant, and names it. The other checks no longer stop on such an account: they use the accounts that exist. It fails without configured accounts when fewer than two users can be one, and is Skipped otherwise. It passes when two configured accounts are in order, and lists other Global Administrators.
- `Emergency-02` fails on an account that is disabled or has no permanent Global Administrator assignment (Microsoft asks for an active permanent assignment, CIS 1.1.2 for accounts that are not disabled).
- `Emergency-03` resolves excluded roles and groups, and fails on an account that is not excluded. An account that a policy excludes directly is excluded, also when a group of that policy cannot be read; `Foundation-10` does the same.
- `Emergency-04` fails when an account is not directly excluded and the campaign targets it directly or through a nested group.
- `Emergency-06`: a confirmation is valid for 90 days instead of 365, because Microsoft asks for a test at least every 90 days.
- `Emergency-07` fails on an account with no phishing-resistant method that is turned on, and on a certificate when the tenant treats certificates as single-factor. It passes and notes when accounts share the same methods. Whether the tenant treats certificates as multifactor is looked up. A passkey on Windows counts only while the Passkey (FIDO2) method is on (Microsoft Learn, Enable Microsoft Entra passkey on Windows); Windows Hello for Business does not depend on it.

**Evidence**

- `Evidence-04` checks the 15 log categories of Microsoft's Zero Trust Assessment (test 21860), with any destination, and fails on a category that goes nowhere or a workspace that no longer exists. Several workspaces are fine.

**Foundation**

- `Foundation-01` fails when no Entra ID P1 is found, or a policy needs a license the tenant does not have (P2 for risk, Intune Plan 1 for a compliant device or app protection).
- `Foundation-09` also fails when the MFA baseline excludes an application, directly or by filter (Microsoft Learn, CIS 5.2.2.2; Zero Trust Assessment test 35001 excludes Azure Rights Management Services, which still counts here). A policy with MFA as one alternative among other controls (operator OR) is not a baseline. A name that cannot be looked up no longer stops the result; the app id is shown.
- `Foundation-10` fails when an emergency account is not excluded from a Microsoft-managed policy that is on (enabled), and resolves excluded roles. A gap in a Microsoft-managed policy that is in report-only is named in the result and the table but does not fail, because Microsoft can switch it on.
- `Foundation-11` passes from 192 policies with a note that room is running out, and fails at the limit of 240.
- `Foundation-12` judges each excluded application: allowed in a policy that blocks everything else, covered by another policy that is on, or a gap. Office 365 and Microsoft Admin Portals count as apps, and a policy for Office 365 covers Exchange Online, SharePoint Online and Teams. Excluding the Device Registration Service from a policy that blocks device code flow is by design (Microsoft Learn). The MFA baseline for all users fails with an excluded application (CIS 5.2.2.2), unless another policy that is on is itself a complete baseline for the same users: all users, all resources, no app exclusion and no narrowing condition.
- `Foundation-14` names an excluded app that does not exist in the tenant instead of skipping the check.
- `Foundation-15` only needs a list that a policy refers to.

**Governance**

- `Govern-01` fails on an excluded user, group or role that nothing accounts for. Emergency accounts, the Directory Synchronization Accounts role and its holders, a group that no longer exists, groups in an active access review that covers everyone in them, and accepted objects are accounted for. Guest and external user types are listed, not judged.
- `Govern-04` runs the checks related to a Microsoft change and fails only when one of them fails.

**Identity**

- `Identity-03` fails on every member who cannot do MFA (CIS 5.2.3.4) and resolves excluded roles.
- `Identity-05` judges policies that target applications (not only authentication contexts or user actions), resolves excluded groups and roles, and is Skipped when only applications (service principals) hold the role.
- `Identity-06` fails on an excluded group without an owner. Groups synced from on-premises and groups managed in Exchange have no owners in Graph, so they are listed and never a gap.
- `Identity-07` also fails on a dynamic group that a policy uses and whose last processing failed.
- `Identity-08` fails on a group that is not protected, and accepts a restricted management administrative unit.
- `Identity-09` passes on two to four Global Administrators and fails on one and on five or more (Microsoft Learn: fewer than five; CIS 1.1.3: two to four). A group that cannot be read gives Skipped below five users, because it may add people, and a note above that.
- `Identity-10` allows emergency accounts and the synchronization account in an exclusion group and fails on any other holder of a directory role.
- `Identity-11` also requires approval with an approver for Global Administrator (Zero Trust Assessment test 21817, CIS 5.3.4). A policy with MFA and another control (operator OR) does not enforce the authentication context.
- `Identity-16` fails when guests have the same access as members or the Limited level. Zero Trust Assessment test 21792 asks for Restricted; CIS 5.1.6.2 also accepts Limited, and Zero Trust comes first.
- `Identity-18` fails on a service principal with an active risk (Zero Trust Assessment test 21862).
- `Identity-19` is now High and fails when a user who is not an emergency account has a permanent Global Administrator assignment (Microsoft Learn, PIM deployment plan; Zero Trust Assessment test 21815; CIS 5.3.1). A user who holds the role through a group is listed and never fails, because PIM for Groups can make that membership temporary.
- `Identity-20` no longer counts trust for MFA or hybrid joined devices as a way in for guests: the policy asks for a compliant device. It fails when no partner or default setting accepts compliant devices.

## 0.3.1

Checks that pass only when the result is true. The coverage checks now judge every user instead of one all-users policy, and several checks that passed too easily now test what they say.

- Validated with `Test-MtPack` (valid, `Low` risk), the local Pester regression suite with no known failures, an independent review of every change, and end-to-end runs in a test tenant and a production tenant, checked against the raw Graph data.

### Added

- `CAInventory.ReportOnlyMinimumDays` (default 14, 1 to 30): on the Policy impact page, a report-only policy with no impact that has been in report-only for fewer days, or since an unknown date, shows **too short to judge** instead of looking ready to switch on.

### Changed

- **Coverage per user.** `Foundation-09`, `-16`, `-17`, `Auth-19`, `Identity-21`, `-22`, `-23`, `Condition-07` and `Device-12` used to pass on any enabled policy for all users, whoever it excluded. They now judge each user: a user is covered when at least one enabled policy that meets the check, without narrowing conditions, includes the user (all users, directly, through a group, through an actively held role or through the guest type) and does not exclude them, because exclude wins over include (Microsoft Learn). So a tenant built on personas or groups passes as well as one built on All users, as long as everyone ends up covered. Population: all enabled users for `Foundation-09`, `-16`, `Identity-22`, `Condition-07` and `Device-12`; every active holder of the admin roles for `Foundation-17` and `Auth-19`; guest users for `Identity-21` and `-23`, and guest types without a user object per type. Uncovered emergency accounts and Directory Synchronization Accounts holders are allowed. Anyone else uncovered fails the check and is named; without configured emergency accounts it gives Investigate. A user whose coverage depends on a failed read never counts as covered. Users, group members and role holders are read once per run and shared between checks. Basis: Microsoft Learn on users and groups and emergency access, Zero Trust ("an exclusion group as a temporary solution only").
- `Foundation-09` also requires All resources and no narrowing condition (platform, location, client apps, risk, device filter, authentication flows), as in the Microsoft template "Require MFA for all users". Excluded apps and an application filter in exclude mode give Investigate.
- `Identity-09` counts every person with Global Administrator, permanent, active and eligible, groups included: fewer than five passes, five or more fails. Microsoft recommends fewer than five. Title: Number of Global Admins.
- `Identity-11` tells the PIM authentication context cases apart. With no policy on the context, Entra falls back to plain MFA only as a safety net for a configuration mistake, so it still fails, now with that explanation. A policy that excludes eligible users of the role also fails.
- `Device-03` passes only when every managed device is compliant; otherwise Investigate with the percentage and the devices.
- `Device-07` fails above 10 devices per user (CIS Microsoft 365 Foundations Benchmark 5.1.4.2; Microsoft's default is 50).
- `Condition-12` passes when Global Secure Access signaling for Conditional Access is enabled. It could not pass before.
- `Emergency-08` passes only when every emergency account has a permanent Global Administrator assignment, not one of them.
- `Device-06`, `Foundation-11` and `Auth-17` say where their values come from: Microsoft's defaults, the documented limit of 240 policies, or the pack's own margin.

### Fixed

- `Emergency-03` and `Foundation-10` counted every enabled policy, also policies that do not include the emergency accounts, such as policies for agents, guests or workload identities. They now count only policies that include the account.
- `Condition-03` passed on a session control in a policy that is off or report-only.
- `Emergency-04` treated a Microsoft-managed registration campaign as covering all users, also when it has include targets (fixed earlier for `Auth-09`).
- `Foundation-09` looked up app keywords such as `MicrosoftAdminPortals` as an app id.
- `Foundation-16` and `-17` counted a policy narrowed to, for example, medium sign-in risk as coverage. Narrowed policies no longer count, except the narrowing a check is about (platforms for `Device-12`, authentication flows for `Condition-07`, locations for `Identity-22`).
- A deleted group that a policy still references (shown as a GUID) gave a false Failed or Investigate. It now includes and excludes nobody.
- A group with only emergency accounts was not recognised when no emergency accounts were configured.
- A configured emergency account that does not exist in the tenant gave a bare "NotFound". The checks now name the account and the setting to fix.
- In the coverage tables, an exclusion is named only for a policy that includes the user; a policy that never included the user no longer shows as "Excluded by". A narrowed policy with an exclude group is now named for an uncovered user too.

## 0.3.0

A Policy impact page, a target policy set for replacing Conditional Access, and much faster runs in busy tenants.

- Validated with `Test-MtPack` (valid, `Low` risk), offline harnesses, a comparison of Graph and Log Analytics results per policy in a test tenant, an independent review of the changes, and end-to-end runs in a test tenant and two production tenants (one with two workspaces and about 500,000 non-interactive sign-ins in 14 days).
- A run in a busy tenant takes about 9 minutes; before, the same tenant took 52 minutes and the Policy impact page could not be measured.

### Added

- `Identity-23` Authentication strength without SMS or voice for Entra-backed external users: B2B collaboration member, B2B direct connect, local guest and service provider users need a strength without SMS or voice, or a block. It is the second half of the same two-policy split, and follows tester feedback. A strength that only home-tenant methods can meet gives a note, not a failure.
- **Policy impact** report page: per policy in the target set, which users it blocked (On) or would block or prompt (Report-only), from interactive and non-interactive sign-ins over `CAInventory.ImpactLookbackDays` (default 14, 1 to 30). Block rate with `CAInventory.ImpactBlockThresholdPercent` (default 10), a per-user view and CSV.
- `CAInventory.TargetPolicyInclude` and `CAInventory.TargetPolicyExclude`: policy ids or names, `*` allowed. The Rollout waves and Policy impact pages measure this set; report-only policies in it count as On. The checks keep measuring the tenant as it is.
- Non-interactive sign-ins come from Log Analytics when the workspace provably holds the whole window. Identical sign-ins are grouped with a count, so numbers stay exact; any gap falls back to Graph for the whole window.
- With several workspaces, the one in the subscription selected in Azure is used. `CAInventory.WorkspaceId` still wins. Evidence-04 names the workspace and what chose it.
- `docs/`: configuration, report pages, tests and troubleshooting. The README keeps the settings table, configuration examples and the test families.

### Changed

- `Identity-21` now covers only B2B collaboration guest users and other external users, and counts only the Require multifactor authentication grant control or a block. An authentication strength alone no longer counts, because it applies only to external users who sign in with Microsoft Entra ID. This follows tester feedback and the community "Recommended Two-Policy Split" for guest MFA.
- Policies and sign-ins are read once per run. The sign-in log is read in one-day slices, five at a time, within the Graph reporting limit. Report-01 reuses the results of checks that already ran.
- Only `Foundation-04` and `Auth-14` are long-running, so a run with `-AllPacks` still gets the report pages.
- Report-only policies that require app protection get their own status, App protection: not testable in report-only. Microsoft Learn: report-only does not run that control and logs a failure even when the app would pass. They no longer count as would block.
- Report-only token protection failures with status code 1004, or 1003 on macOS and iOS, count as would prompt: the user upgrades the device registration once. Other codes stay would block, and the reason names the code. The code comes from Log Analytics.

### Fixed

- `Evidence-02` gave `Investigate` and counted a report-only policy as enabled when the log returned `notEnoughInformationReporting`.
- `Condition-11` and the Policy impact page counted sign-ins twice that Log Analytics had ingested twice. Each sign-in id now counts once.
- A sign-in page that hit the 300 s Graph timeout stopped the read. It is now asked again up to twice.
- Read errors named AuditLog.Read.All and Entra ID P1 for every failure; now only for 401 and 403.
- `Auth-05`, `-06` and `-07` did not know 'Phone call approval' sign-ins.
- `Device-11` stopped at a policy that targets no users.
- The Policy impact page counted results from before a switch between On and Report-only in the window, so a policy switched on showed old report-only failures as blocked. It now measures the current state from **In this state since**.
- Failures logged while a sign-in waited for MFA or MFA registration (AADSTS 50072, 50074, 50076, 50079) counted as blocks. The completed sign-in is logged again, so these are left out.
- `notAppliedAllAppsExclusion` and `reportOnlyNotAppliedAllAppsExclusion` (Graph beta) showed as unknown results; they count as not applied.
- The certificate prompt warning showed for hybrid joined devices; it is for compliant device only.
- Log Analytics completeness was checked per day, so an export that stopped for a few hours went unnoticed. Every hour with interactive sign-ins in Graph must now have non-interactive ones in the workspace.
- `Set-AzContext` to another subscription had no effect in the same PowerShell session. The workspace is now looked up per tenant and subscription.
- `?` and `[ ]` in target policy names worked as wildcards; only `*` does.


## 0.2.0

Six new checks on explicit Microsoft recommendations, findings written for administrators, and fixes found by checking every new and changed check against raw Graph data and by runs in five tenants.

- Validated with `Test-MtPack` (valid, `Low` risk), offline fixtures, a cross-check of the new and changed checks against independent Graph reads of a test tenant, and end-to-end runs in five tenants (one test tenant, one with only report-only policies, three production tenants). Long-run validation has not been done.
- A run takes about 2 to 3 minutes; before, the sign-in log was read five times and a run could take 18 minutes.
- Conditional Access policies, named locations, the authentication methods policy and compliance policies are read from Graph beta, because v1.0 leaves out data the checks need.

- Add a Theme button (system, light, dark) to the report pages, because Maester does not pass its theme to attached pages.
- Make the pack page easier to scan, clarify connection options and report privacy, and document all pack settings.
- Correct the `Auth-07` no-usage status and test documentation path in the README.

### Added

Six checks that pass or fail on an explicit Microsoft recommendation. They read only the Conditional Access policies, so no new permission is needed. Report-only and disabled policies never count. The pack now has 103 checks.

- `Auth-19` Phishing-resistant MFA enforced for administrators: every one of the 14 roles Microsoft names is targeted by an enabled policy with a phishing-resistant authentication strength on all resources. `config/admin-roles.json` now lists their role template ids. Maps to CIS 5.2.2.5.
- `Foundation-16` MFA for Azure management: an enabled all-users policy requires MFA or an authentication strength for the Windows Azure Service Management API.
- `Foundation-17` MFA for Microsoft Admin Portals: each of the 14 admin roles is covered by an enabled policy that requires MFA or an authentication strength for Microsoft Admin Portals. The Microsoft-managed policy counts only once it is on.
- `Identity-21` MFA for guests and external users: an enabled policy requires MFA, an authentication strength or a block for both B2B collaboration types on all resources.
- `Identity-22` Security info registration protected: an enabled all-users policy protects the Register security information user action with MFA, an authentication strength, a compliant device or a block.
- `Device-12` Unknown device platforms blocked: an enabled all-users block policy includes any platform and excludes the supported ones.
- `helpers/PolicyGrant.ps1`: shared checks for enabled state, MFA without an OR bypass, block, role coverage and application targeting.

### Changed

- Every finding now reads for an administrator, not a developer. "What Maester found" starts with one or two plain sentences with the counts and what it means for users, then a table with names instead of object ids, an **Expected** line on `Failed` and `Investigate`, and links to the affected policies, users or groups in the portal. The raw data stays, at the bottom and limited to the objects the finding is about. Limits such as "this does not prove enforcement" moved from the finding to the **Not proven** section of each test's documentation. Statuses and verdict logic are unchanged. Names come from extra GET reads on `directoryObjects`, `directory/deletedItems` and `servicePrincipals`; a group that is gone for good keeps its id because no name exists anymore.
- `helpers/Finding.ps1`: counts with the right plural, markdown tables, name lookup and the policy state as On, Report-only or Off. `Complete-CAInvTest` takes `-Table`, `-Expected` and `-AffectedObjects`.
- `Evidence-09` now passes only when an enabled user risk policy requires remediation or a password change at high user risk and an enabled sign-in risk policy requires MFA, an authentication strength or a block at high sign-in risk, without combining both conditions in one policy. Before, any risk condition passed. Maps to CIS 5.2.2.6 and 5.2.2.7.
- `Condition-07` now passes only when an enabled all-users policy blocks device code flow on all resources. Before, any use of the authentication flows condition passed. Maps to CIS 5.2.2.12 and ATT&CK T1528.
- `Foundation-16` and `Foundation-17` are linked to the mandatory Azure MFA dates in `config/lifecycle-dates.json`.
- The sign-in log is now read once per run and only with the fields the checks use. `Condition-09`, `Condition-10`, `Condition-11`, `Evidence-01` and `Evidence-02` no longer each page through the whole log, which took most of a run's time in a tenant with a few thousand sign-ins.

### Fixed

- `Auth-05` and `Auth-07` gave `Investigate` in every tenant where people sign in with Windows Hello for Business, because that method has no row in the authentication methods policy (it is set up through Intune or Group Policy). It now gets a row of its own, 'Managed outside the methods policy', with its registrations, sign-ins and strength eligibility; `Auth-05` lists it but does not count it, like password. The method names in `Auth-05`, `-06` and `-07` come from one helper, which also names password and verifiable credentials.
- `Device-02` and `Device-04` gave `Investigate` ("A compliance policy has no platform type") when a tenant had a compliance policy of a type v1.0 does not know: v1.0 returns it as the bare base type, without `@odata.type`. Compliance policies are now read from beta, as `Device-10` already did, an AOSP policy counts as Android, and the error names the policy.
- `Auth-16` now checks the custom banned password list (CIS 5.2.3.2): it passes when Enforce custom list is on and the list holds at least one term. Microsoft's global list always applies and cannot be turned off, so the old pass on "no settings saved" and the old fail text ("passwords are not checked against the banned password list") were wrong. No Password Rule Settings now gives `Failed`. Severity goes from High to Medium, because the global list already protects.
- `Condition-06` asked for review of every mode except `strictEnforcement`, so a strict location policy was flagged and the default was treated as the goal. It now passes when no enabled policy changes CAE, and asks for review when an enabled policy turns CAE off or enforces strict location, with what each mode means. It sends `Prefer: include-unknown-enum-members` so `strictLocation` is not returned as `unknownFutureValue`. Report-only policies are listed but no longer need a decision.
- `Device-10` passed as soon as any connector existed, also one that is Not set up or Unresponsive. It now checks per platform: every compliance policy that requires a device threat level must get threat data from a connector that is Enabled with that platform turned on (`androidEnabled`, `iosEnabled`, `windowsEnabled`, `macEnabled`; the connectors are read from beta, because v1.0 has no macOS toggle). A gap is `Failed`, because Intune then does not enforce the threat level or does not mark the devices compliant. Source: Intune Mobile Threat Defense overview and the `mobileThreatDefenseConnector` Graph reference.
- `Evidence-02` counted `reportOnlyNotApplied` as report-only coverage, so an app whose report-only policies did not match either was labelled report-only. Only `reportOnlySuccess`, `reportOnlyFailure` and `reportOnlyInterrupted` count now.
- `Device-09` read a missing `deployedAppCount` as 0 apps; it now gives `Investigate` instead of a possible false `Failed`.
- Permissions: add `Domain-InternalFederation.Read.All` (the only read permission `domains/{id}/federationConfiguration` accepts, so `Auth-18` failed on every federated domain), `Policy.Read.DeviceConfiguration` (`Device-07`, needed app-only) and `AuthenticationContext.Read.All` (`Foundation-15`). Source: Graph permissions per endpoint.
- `Identity-17` claimed that managed identities and application service principals fall under Conditional Access for workload identities. Only single-tenant apps registered in your own tenant do; Microsoft, third-party and multitenant apps and managed identities do not. The table now splits them that way.
- `config/lifecycle-dates.json`: add the SMS and voice retirement (passkeys auto-enabled 2026-09-01, Microsoft-provided SMS and voice retired 2027-02-01, for active Global Administrators and external users 2027-07-01), correct the phase 2 postponement text and the tense of the ID Protection retirement.
- `Condition-10` passed when a policy blocked only one of the two legacy client types. It now fails unless policies that are on block both Exchange ActiveSync and other legacy clients, as Microsoft's template does.
- `Condition-05` failed on report-only and off policies that turn off resilience defaults. Only a policy that is on fails now; report-only and off policies give Investigate, because turning one on turns off resilience defaults for the tenant.
- `Identity-21` now follows Microsoft's Zero Trust policy "Require MFA always for guests and external users": all six guest and external user types must be covered, not only the two B2B collaboration types. Coverage is added up per type across policies, and the table shows per type which policy covers it or what is missing. An authentication strength no longer counts for B2B collaboration and other external users, because it does not apply to guests who sign in with a Microsoft account, Google, SAML/WS-Fed or an email one-time passcode. Selecting every sign-in-risk level no longer counts as a narrowing condition.
- Conditional Access policies are now always read from beta. The v1.0 list leaves out policies that use a beta-only setting (seen in a test tenant: the two policies that customize Continuous Access Evaluation), so policy counts and the checks that look at every policy missed them.
- `Device-10` read compliance policies from v1.0, where a Windows compliance policy does not return `deviceThreatProtectionEnabled`, and counted policies that are not assigned. It now reads beta with assignments and counts only assigned policies; unassigned ones are named in the summary.
- `Condition-12` read named locations from v1.0, but the Global Secure Access compliant network location (`compliantNetworkNamedLocation`) is a beta-only type, so the check could skip in a tenant that uses it. Named locations are now always read from beta.
- `Condition-01` would report the Global Secure Access compliant network location as dead configuration to delete. Global Secure Access creates that location itself, so it is left out of the count and mentioned in the summary.
- `Identity-08` stopped with Investigate when a group returned `isAssignableToRole` as null, which Graph does for most groups. Null now means not role-assignable, the documented default.
- `Emergency-03` counted only the policies that certainly do not exclude an emergency account in its summary, while the table also listed policies where a role exclusion may cover it; the summary now names those too.
- `Evidence-02` counted a failed sign-in without Conditional Access as a coverage gap. A sign-in that fails before the user is known (for example a wrong answer to a remote sign-in challenge) never reaches Conditional Access and gives no access, so only successful sign-ins count now.
- `Auth-10` said the registration campaign reaches nobody when the deleted groups were excluded groups and the campaign targets all users. It now says which side the deleted groups were on: a deleted excluded group excludes nobody.
- The authentication methods policy is now always read from beta. v1.0 leaves out hardware OATH tokens, password and federated identity credentials, so `Auth-01` and the method matrix (`Auth-05` to `Auth-07`) missed hardware OATH, and the registration campaign lacked whether registration is required after the allowed snoozes (`Auth-08`, `Emergency-04`). Password and federated identity credentials are added to the method mode map; `Auth-01` lists password but does not count it as a method that is on or off.
- `Auth-08` named deleted groups 'a user or group'; it now says 'a deleted or unknown group'.
- A policy limited to legacy clients, such as a legacy authentication block, counted as coverage for all sign-ins: `Identity-21` counted the legacy block as MFA for every guest. A new helper, `Test-CAInvPolicyModernClients`, now requires that a policy covers browser and mobile apps and desktop clients (or all client apps) in `Identity-21`, `Identity-22`, `Auth-19`, `Foundation-16`, `Foundation-17`, `Device-12`, `Condition-07` and `Evidence-09`. A policy limited to those modern clients counts: legacy clients cannot do MFA, and `Condition-10` checks that they are blocked. A policy limited to authentication flows (device code flow or authentication transfer) does not count either: in a test tenant `Identity-21` counted two such blocks as MFA for every guest type. `Identity-21` also no longer treats a platform condition that includes all platforms as a limit.
- `Identity-22` named no policy when the only ones targeting the action were report-only or off; it now lists them, as other checks do.
- `Identity-22`: when the protection rests only on a compliant or hybrid joined device, the summary says it is not MFA and that users without a managed device need another way in.
- `Auth-18`: when `federatedIdpMfaBehavior` was never set, Entra still honors the older `SupportsMfa` setting, which Microsoft Graph does not return. The documentation says so.
- Framework mappings: `Emergency-02` no longer maps to CIS 1.1.1 and SCuBA MS.AAD.7.3, which cover all privileged accounts while the check covers only emergency accounts; `Emergency-01` names CIS 1.1.2 (two emergency access accounts) in its documentation but does not map to it, because Maester's CIS list has no 1.1.2 and would warn on every run. `config/cis-map-v6.json` and `cis-map-v7.json` are removed: they held placeholder ids and nothing read them.
- Drop `Reports.Read.All`: no endpoint the pack reads accepts it (`userRegistrationDetails` needs only `AuditLog.Read.All`).
- `config/lifecycle-dates.json`: the All resources baseline-scope enforcement began on 2026-06-15, not 2026-03-01 (Learn, Improved enforcement for All resources policies with resource exclusions).
- `config/policy-method-mode-map.json`: email and FIDO2 cannot be a preferred MFA method, so they no longer map to one; add hardware OATH tokens.
- Wording checked against Microsoft Learn in the documentation of `Foundation-03`, `-04`, `-16`, `Identity-05`, `-07`, `-09`, `-13`, `Emergency-08`, `-09`, `Auth-05`, `-06`, `-09`, `-17`, `-18`, `Condition-04`, `-06`, `-07`, `-09`, `Device-07`, `-08`, `Emergency-04`, `Evidence-06` and `-09`: claims that Microsoft does not make were removed or narrowed.
- README: `CAInventory.IncludeSensitiveMethodDetails` is used only by `Auth-14`, not by `Auth-16` or `Identity-17`.
- `Evidence-02` and the other sign-in checks: send `Prefer: include-unknown-enum-members` so report-only results are no longer returned as `unknownFutureValue` and counted as enforced.
- `Condition-12`: read `networkAccess/settings/conditionalAccess` (`signalingStatus`) instead of the property-less `networkAccess/settings`.
- `Auth-09`: a Microsoft-managed (`default`) registration campaign only counts as all users when it has no include targets.
- `Auth-11` and `Auth-12`: the phishing-resistant method list is now derived from `config/method-strength-map.json` (weight 5), so it also recognizes synced passkeys, the hardware passkey, the Windows Hello passkey and the macOS platform credential.
- `config/method-strength-map.json`: add `builtInStrengths` per method from Microsoft's built-in authentication strength table, add the QR code PIN method, and record sources, verification date and which parts are Microsoft-documented versus this module's judgment.
- `config/ca-policy-known-properties.json`: drop `partialEnablementStrategy` and the v1.0 `description`, which the Graph documentation does not list.

## 0.1.0

First release of the pack for Maester 3.

- Standalone, read-only Conditional Access rollout-readiness tests for Microsoft Entra ID, Microsoft Intune and Azure Log Analytics (`TenantWrites: []`). No earlier CAInventory run or assessment export is needed.
- Checks that use sign-in logs (`Auth-05` to `Auth-07`, `Evidence-04` to `Evidence-06`) read Log Analytics through the Azure connection. The `CA.Inv.LogAnalytics` connector is an optional override.
- MCSB v2 framework mapping in `tests/frameworks/mcsb-v2.json`.
- `MP.CA.Inv.Report-01` adds two pages to the Maester report: Rollout waves and Registration & methods. It ends as `Skipped` and does not count towards the pass rate. Turn the pages off with `CAInventory.AttachReport = false`; the Registration page lists every member user, so treat the report as confidential.
- Validated with `Test-MtPack` (valid, `Low` risk) and end-to-end against one test tenant, including the report pages and measured usage through Log Analytics. Multi-tenant and long-run validation have not been done.

Pre-release builds used code `CAI`. This release uses name `CAInventory`, code `CA.Inv` and a new Guid.

- Test IDs are `MP.CA.Inv.*`, the connector is `CA.Inv.LogAnalytics`, and you run the pack with `Invoke-Maester -Pack CA.Inv`.
- Remove an installed `CAI` build first with `Uninstall-MtPack -Id 0125joel.cainventory`, and rename the `Connections` key in `maester-config.json`.
- Internal helper and test functions use the prefix `CAInv`. The settings `CAInventory.*` and the pack Id are unchanged.

Result statuses: a test that can measure the answer now ends as `Passed` or `Failed`, and a test that did not run ends as `Skipped`.

- No Azure context, `CA.Inv.LogAnalytics` not connected, or no sign-in workspace for measured usage gives `Skipped` instead of `Investigate` (`Auth-05` to `Auth-07`, `Evidence-04` to `Evidence-06`). No Azure context uses Maester's `NotConnectedAzure` reason.
- No emergency accounts configured gives `Skipped` (`Emergency-02` to `Emergency-05`, `Emergency-07` to `Emergency-09`). `Emergency-01` stays the single review signal.
- Nothing observed in the window gives `Passed` (`Condition-09`, `Evidence-03`, `Evidence-08`). No sign-ins at all gives `Skipped`.
- Microsoft defaults count as measured: no Password Rule Settings gives `Passed` (`Auth-16`, `Auth-17`).
- New `Failed` paths: retention shorter than requested or only Graph retention (`Evidence-05`, `Evidence-06`), all-users policy without exclusions (`Foundation-07`, legacy-only policies ignored), administrators without a phishing-resistant method (`Auth-12`), device registration without MFA (`Device-07`), traffic covered only by report-only policies (`Evidence-02`), CA management actions without a protected action (`Identity-13`), PIM activation without MFA, enforced authentication context or justification (`Identity-11`).
- `Identity-11` now checks that an authentication context is backed by an enabled CA policy that requires MFA or an authentication strength.
- Only deleted groups referenced gives `Skipped` (`Identity-06`, `Identity-08`, `Identity-10`, `Auth-10`); `Auth-09` and `Auth-10` no longer review because of deleted groups. Foundation-05 reports the deleted references.
- New setting `CAInventory.ManualConfirmations` (`TestId=yyyy-MM-dd`): a recorded manual review turns `Auth-15`, `Emergency-06` and `Govern-02` into `Passed` for 365 days.
- `Device-11` skips when every app-protection policy targets only platforms other than iOS and Android. `Condition-06` ignores disabled policies.
- Without `CAInventory.TenantId` or a `CA.Inv.LogAnalytics` tenant, ARM reads use the tenant of the Graph connection. Before, `Auth-05` to `Auth-07` and `Evidence-04` to `Evidence-06` skipped as not connected to Azure even when Azure was connected to the same tenant.
- Measured method usage (`Auth-05` to `Auth-07`, Report-01 method matrix) now counts every succeeded authentication step, also in sign-ins that end in an interrupt such as 50097 or 50199. Before, only records with ResultType 0 counted, and those usually say only "Previously satisfied", so every method showed 0 use. A step repeated across one sign-in flow counts once. `Auth-07` is `Skipped` when no method use is observed.
- Log Analytics needs no separate connection: with `Connect-Maester -Service Graph, Azure` the pack gets its Log Analytics token through the Azure connection and uses the one workspace that receives the Entra sign-in logs. The `CA.Inv.LogAnalytics` connector is now an optional override and needs no settings either. The environment variables are `MAESTER_CA_INV_LOGANALYTICS_*` (the README still named the old `MAESTER_CAI_*`).
- `Device-03` skips when no Intune managed devices exist, instead of failing on 0 of 0.
- `Govern-05` no longer fails on `Report-01`, which is not a control and has no catalog entry.

Maester 3 metadata on every test, checked per test against its logic.

- `Product` is where you fix a `Failed` result: the Intune tests (`Device-01` to `Device-06`, `Device-08` to `Device-11`) are now `intune`; the rest stay `entra`. `RelatedProduct` names a second product where the fix depends on it.
- Every test declares `Feature`, `Area`, `ResourceType` and `Tag`. Non-`Info` tests declare `UserImpact` and `ImplementationCost`. 67 tests have a Microsoft Learn `HelpUrl`.
- Tags: the section, the rollout wave (`Wave-Emergency`, `Wave-Admins`, `Wave-Users`) and `Rollout`. The suite adds `CAInventory` and `ConditionalAccess`.
- New strict control mappings: `Identity-12` to `cis-m365:5.3.3` and `Evidence-04` to `cisa-scuba:MS.AAD.4.1`. A control or ATT&CK technique is only mapped when the test decides on the same setting.
- `Govern-05` accepts the products `entra`, `intune`, `azure`, `microsoft-365`, `defender` and `purview`, and fails on a test without product, feature, area or resource type.

# Report pages

`MP.CA.Inv.Report-01` adds three pages to the Maester report, under **Reports** in the pack menu. The test is not a security control.

The pages list users. Treat the report as confidential. `CAInventory.AttachReport = false` or `-RedactUserIdentity` leaves them out.

## Rollout waves

Per wave (emergency accounts, admins, end users): the conditions, their status (`Ready`, `Gap`, `Review required`, `Not assessed`) and whether the wave may open. Each condition links to its test.

- `Emergency-06`, and `Emergency-10` when it finds no proven alert, need a manual confirmation and do not hold a wave back on their own.
- An inventory check (`Auth-01`, `Auth-11`) lists facts and gives no verdict, so it does not hold a wave back. When it could not be read, it does. A condition with only an inventory check needs a manual confirmation.
- For phishing-resistant admins, `Auth-12` decides, guest administrators and administrators without a registration row included. For MFA registration, the user list decides. One unregistered end user does not hold back the admin wave. Key restrictions of passkeys are checked for administrators only; a phishing-resistant value that cannot be established is shown as unknown, not as a gap.
- `Report-01` reuses the results of the checks that already ran. Run it on its own and it evaluates the checks behind all conditions again, which takes longer.

### Target policy set

When you replace Conditional Access, the new set is usually in report-only next to the old set that is still On. With `CAInventory.TargetPolicyInclude` and `CAInventory.TargetPolicyExclude` you choose which policies are judged, by every check that reads policies and by the report pages:

- only Include: just those policies;
- only Exclude: every other policy;
- both: Include, minus Exclude (Exclude wins);
- a report-only policy in the set counts as On, an Off policy stays Off;
- a policy outside the set does not exist for the checks, also when it is On.

The checks judge the design of the set. A check that passes only because report-only policies count as On is **Passed**, and its first line says `By design, not enforced yet`. The line **Still in report-only** below it names the policies to switch on. When the check cannot be repeated with only the policies that are On, the line says `By design` and that this could not be confirmed. `Foundation-06` is **Failed** while a policy in the set is not On, so a run shows in one place whether the design is enforced. When every policy in the set is Off, there is no design to judge: checks that would pass are **Investigate**. When the set matches no policy, every check that reads the policies is **Investigate**; a check that only lists stays **Skipped**. In both cases `Foundation-06` is **Failed**. Two groups of checks can still pass when every policy is Off: `Identity-11`, on a setting outside Conditional Access, and `Foundation-01`, `-05`, `-14`, `-15`, `Condition-08`, `Device-09`, `Device-11` and `Govern-01`, which do not depend on the policy state. In the raw data of a result, a report-only policy that counts as On has `state` `enabled` and `caiInvPromoted` `true`. In a finding table its State column reads `On (report-only in tenant)`. `Condition-12` judges the Global Secure Access setting, so its result does not depend on the set.

Exceptions: `Foundation-11` counts every policy, because the limit is tenant-wide. `Foundation-06` judges the real states of the policies in the set. `Evidence-02` and the other checks that read sign-in history show what really happened. The Policy impact page keeps the real states, so it can tell blocked from would block.

The results and pages say which set they used and name entries that matched no policy.

## Registration & methods

Every member user: admin status, MFA registration, phishing-resistant method, strongest and preferred method, last sign-in and registered methods. With filters, sorting and CSV export.

The method matrix shows observed use from Log Analytics. Without Log Analytics it shows `Not measured`, never `0`. When Log Analytics misses sign-ins for some periods, the page names the periods read from Graph and the periods that could not be read. Last sign-in needs Entra ID P1; without it the column shows `Unknown`.

## Policy impact

Per policy in the target set (all policies without one): who it blocked when On, or would have blocked or prompted in report-only. From the interactive and non-interactive sign-ins of the last `CAInventory.ImpactLookbackDays` days.

Per policy: state, targets, requirements, since when it is in this state, users blocked and prompted, sign-ins evaluated and the block rate. A rate at or above `CAInventory.ImpactBlockThresholdPercent` is marked. Each policy opens to its users with sign-in counts, top app, client, last sign-in and a likely reason. There is a per-user view and CSV export.

| Status | Meaning |
| --- | --- |
| Blocked | Policy On, result `failure`. |
| Would block | Report-only, `reportOnlyFailure`. |
| Would prompt | Report-only, `reportOnlyInterrupted`: an extra step such as MFA or terms of use. Report-only does not show whether the user passes that step (Microsoft Learn). Also a report-only token protection failure the user fixes with a one-time device registration upgrade at the next sign-in: status code 1004, or 1003 on macOS and iOS (Microsoft Learn). Other token protection codes count as would block; the reason names the code. The code comes from Log Analytics; sign-ins read from Graph have no code and stay would block. |
| Unknown result | Entra could not decide (mostly `notEnoughInformationReporting`) or returned a value the pack does not know. |
| App protection: not testable in report-only | The policy requires an app protection policy. Report-only does not run that control: Entra logs `Report-only: Failure` even when the app would pass once the policy is On (Microsoft Learn). The users and apps in scope are listed, with result unknown; check that those apps support app protection and have a policy assigned (`Device-11`). |
| Cannot be tested in report-only | The policy targets user actions, which report-only does not evaluate. |
| Report-only for 5 of 14 days: too short to judge | Report-only and no impact seen, but in report-only for fewer days than `CAInventory.ReportOnlyMinimumDays` (default 14). Not yet proof that the policy is ready to switch on. |
| Report-only start could not be determined: too short to judge | Report-only and no impact seen, but the policy has no change or creation date, so the time in report-only is unknown. |
| No data | Off, or a policy for workload identities. |

### Where the sign-ins come from

Interactive sign-ins come from Graph. Non-interactive sign-ins (mostly token refreshes, often many times the interactive ones) come from the `AADNonInteractiveUserSignInLogs` table in Log Analytics when all of these hold:

- one workspace is selected;
- the Entra diagnostic setting sends `NonInteractiveUserSignInLogs` to it;
- the table is on the Analytics plan and keeps at least the window;
- its data starts within a day of the window start and is less than a day old.

Log Analytics is then the base. Two kinds of moment come from Graph instead, which allows 5 requests per 10 seconds, so in a busy tenant that takes minutes:

- the last two to three hours, because Log Analytics ingestion runs behind;
- a period the workspace misses. A period is recognised when the workspace has no non-interactive sign-ins for a while, although the sign-ins around it, or Graph's successful interactive sign-ins, say there should be some. Graph is then asked whether it has a non-interactive sign-in in the silent part; when it has none, the period was only quiet and is not a gap. When Graph cannot answer, it stays a gap. The half hour before such a period and the three hours after it are read from Graph too, because the workspace can be incomplete then;
- the first 24 hours after the export to the workspace started, when that falls in the window, because the workspace receives only part of the sign-ins at first. The 24 hours are a margin of the pack, not a Microsoft figure. The time before the export started is read elsewhere too. An export that was silent for a day or longer, or that stopped within its first day, counts as started again. When Graph does not keep the whole window (seven days without Microsoft Entra ID P1) and the export started more than a day after its start, the whole window is read from Graph.

Each moment of the window comes from one source only, so nothing is counted twice. The page names the periods read from Graph. When the workspace reports that its [daily cap](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap) was reached, the page names those times too; Log Analytics then stops collecting until the cap resets. If reading a missing period from Graph fails, the page shows the read error instead of a partial count.

**Faster with Microsoft Defender (optional).** Large missing periods can come from the `EntraIdSignInEvents` table of [advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table) instead of Graph. It holds the same sign-ins with the same Conditional Access results, and can group them in the query. The pack uses it when the Graph connection has `ThreatHunting.Read.All`; [configuration](configuration.md#permissions-and-licenses) shows what else it needs. The page names the periods read from Defender.

- Parts of ten minutes, spread over each period, come from Graph and are counted in Defender too. When Defender holds fewer in one of them, or when there are too few sign-ins to compare, the whole period is read from Graph. The time between two checks is not compared, so a loss in Defender that falls exactly there is not seen.
- The same happens when Defender refuses, fails or gives an incomplete answer. The page then says why.
- The pack runs one hunting query at a time and stops when the quota is used up or the account may not hunt, because everyone who hunts in the tenant shares one [CPU quota](https://learn.microsoft.com/defender-xdr/advanced-hunting-limits).
- Defender gives an error code without its text. The page takes the most common text for that code from the sign-ins of the other sources; when there is none, it names the control that was not met.

The limit: a period in which the workspace holds only part of the sign-ins is not recognised, so it is counted as it is. Sign-ins read from Graph or Defender have no token protection code, so a token protection failure in such a period counts as a block.

Azure Monitor does not guarantee that every log record arrives; Microsoft says small data losses can occur ([Resource logs](https://learn.microsoft.com/azure/azure-monitor/logs/resource-logs)). A user with a single blocked sign-in can therefore be missing. Set `CAInventory.ImpactGraphOnly` to `true` to read everything from Graph.

The query counts identical sign-ins as one row with a count, so the numbers are exact. Log Analytics can hold the same sign-in twice; each sign-in ID counts once. A truncated or partial answer counts as a failure and the page then reads Graph. The page shows which source it used, and why Graph was used.

### What the page cannot show

- Users who did not sign in during the window.
- The effect of other edits during the window: older sign-ins were evaluated against the older version. Results from before a switch between On and Report-only are left out, so the page measures the current state from **In this state since**.
- Failures logged while a sign-in waited for MFA or MFA registration (AADSTS 50072, 50074, 50076, 50079) are left out: the completed sign-in is logged again with its real results.
- A report-only policy that requires a compliant device can show users on macOS, iOS and Android a certificate prompt. The page warns when those platforms are not excluded.
- *In this state since* is the last change of the policy. It may have been in this state longer.

Microsoft's own **Policy impact (preview)** in the Conditional Access portal uses a sample of the interactive sign-ins. The **Conditional Access insights and reporting** workbook needs a workspace. This page adds the non-interactive sign-ins and full user lists, for the whole target set at once.

## Theme

The pages follow the system light or dark setting. Maester does not pass its own theme to attached pages; use the **Theme** button on the page.

# Report pages

`MP.CA.Inv.Report-01` adds three pages to the Maester report, under **Reports** in the pack menu. The test is not a security control.

The pages list users. Treat the report as confidential. `CAInventory.AttachReport = false` or `-RedactUserIdentity` leaves them out.

## Rollout waves

Per wave (emergency accounts, admins, end users): the conditions, their status (`Ready`, `Gap`, `Review required`, `Not assessed`) and whether the wave may open. Each condition links to its test.

- `Emergency-06` needs a manual confirmation and does not hold a wave back on its own.
- For phishing-resistant admins and MFA registration, the user list decides. One unregistered end user does not hold back the admin wave.
- `Report-01` reuses the results of the checks that already ran. Run it on its own and it evaluates all 22 conditions again, which takes longer.

### Target policy set

When you replace Conditional Access, the new set is usually in report-only next to the old set that is still On. With `CAInventory.TargetPolicyInclude` and `CAInventory.TargetPolicyExclude`, the waves measure the new set:

- an included report-only policy counts as On;
- an excluded policy is left out, also when On;
- an included Off policy stays Off;
- every other policy keeps its state.

The page shows which set it used and names entries that matched no policy. Checks that read sign-in history (`Condition-09..11`, `Evidence-01..02`) still show what really happened.

## Registration & methods

Every member user: admin status, MFA registration, phishing-resistant method, strongest and preferred method, last sign-in and registered methods. With filters, sorting and CSV export.

The method matrix shows observed use from Log Analytics. Without Log Analytics it shows `Not measured`, never `0`. Last sign-in needs Entra ID P1; without it the column shows `Unknown`.

## Policy impact

Per policy in the target set (all policies without one): who it blocked when On, or would have blocked or prompted in report-only. From the interactive and non-interactive sign-ins of the last `CAInventory.ImpactLookbackDays` days.

Per policy: state, targets, requirements, since when it is in this state, users blocked and prompted, sign-ins evaluated and the block rate. A rate at or above `CAInventory.ImpactBlockThresholdPercent` is marked. Each policy opens to its users with sign-in counts, top app, client, last sign-in and a likely reason. There is a per-user view and CSV export.

| Status | Meaning |
| --- | --- |
| Blocked | Policy On, result `failure`. |
| Would block | Report-only, `reportOnlyFailure`. |
| Would prompt | Report-only, `reportOnlyInterrupted`: an extra step such as MFA or terms of use. Also a report-only token protection failure the user fixes with a one-time device registration upgrade at the next sign-in: status code 1004, or 1003 on macOS and iOS (Microsoft Learn). Other token protection codes count as would block; the reason names the code. The code comes from Log Analytics; sign-ins read from Graph have no code and stay would block. |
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
- its data starts within a day of the window start, has no empty day and is less than a day old;
- it has non-interactive sign-ins in every hour in which Graph has interactive ones (except the last two hours, which may not be ingested yet), so an export that stopped for a few hours is caught.

Otherwise they come from Graph, which allows 5 requests per 10 seconds; in a busy tenant that takes minutes. The two sources are never mixed.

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

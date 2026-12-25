# Technical review

This page says how the checks of CAInventory are reviewed for technical correctness. It follows each check along its whole chain: purpose, source, reads, logic, verdict, output and the other checks. Use it for a full review of the pack and for every new or changed check.

The patterns have fixed numbers (`P01`, `P02`, ...). A number is never reused.

## How to judge

Every check gets one judgement for every pattern:

| Judgement | Meaning |
|---|---|
| Good | The pattern applies and there is proof that the check meets it |
| Fault | The check does not meet it |
| Not applicable | The pattern does not apply, with the reason |
| Not measurable | It cannot be proven with the means at hand, with what would be needed |

No pattern is left empty. Proof is a file and line, a source, a test or a measurement. A green test run or an earlier review points to where to look, and is not proof by itself.

A fault is repaired when both answers are yes: can this happen in a real tenant with options that Microsoft offers now, and does the check then give a wrong verdict or an untrue text? Otherwise it is written down as a known limitation.

## Order of a full review

1. Start from a fixed commit.
2. List per check, from the code: reads, helpers, permissions, settings, dependencies and every verdict it can give.
3. Review the shared helpers and `config/` first, then each test family, then the connections between checks, then the measurement in a tenant.
4. A second reader judges each family again, without seeing the first judgement.
5. Record the faults of a family, repair them, and then run the same review of that family again. Use a blind review on the repair where needed.
6. Try the method first on a few checks with faults that were put in on purpose. A fault that is missed means the method changes before the review starts.

## A. Purpose and norm

- **P01:** The title, the `.md`, the docs and the code promise the same, and the code tests exactly that.
- **P02:** The norm was read at the source, is still current, and its number is right. See [test sources](test-sources.md).
- **P03:** Every threshold, role list and other list says what it is: norm, minimum, example or own rule.
- **P04:** Severity, tags, MITRE ATT&CK and framework mappings are really proven by the test.

## B. Applicability

- **P05:** The license is detected correctly, and without it the verdict is right.
- **P06:** The permissions that are asked for are the ones that are used. A refused read gives Skipped and names the permission.
- **P07:** The feature still exists and behaves as assumed: preview, retired, another cloud or another tenant type.
- **P08:** An empty population never passes by itself.

## C. Sources and reads

- **P09:** The endpoint, API version, fields and filters exist. A missing field, `null` and `false` are told apart.
- **P10:** Everything is read: paging, limits, throttling and reads that fail halfway.
- **P11:** The run cache gives every check the same data and keeps a failed read correctly.
- **P12:** Directory objects: nested groups, roles through a group, active and eligible assignments, deleted objects.
- **P13:** Sign-in logs: interactive and non-interactive, retention, report-only results and error codes.
- **P14:** Log Analytics: rights that hide rows without an error, retention, gaps, daily cap, duplicate rows, column types and an empty query.
- **P15:** Microsoft Defender advanced hunting: time span, license, limits, duplicate rows and the fallback when it refuses.
- **P16:** Azure Resource Manager: the right tenant and subscription, and the scope of the rights.
- **P17:** Fixed lists in `config/` are current and have a source and a date.

## D. Logic

- **P18:** A configuration check reads the right setting, also for a default, "not configured" and Microsoft-managed.
- **P19:** A Conditional Access policy is read in order: state, who, where, when, what it asks, and whether that works there. See [CONTRIBUTING](../CONTRIBUTING.md#read-a-policy-in-the-order-of-conditional-access).
- **P20:** Policies count together: a block wins, an exclusion wins, and policy plans and settings outside a policy count too.
- **P21:** Every option of a policy either decides the verdict or is left out for a reason. An unknown setting never counts as protection.
- **P22:** All kinds of identities: guests, agents, service principals, emergency accounts and sync accounts.
- **P23:** Time: UTC, windows and their edges, date formats and culture.
- **P24:** Counting: the unit (row, sign-in, user), double counting and rounding.
- **P25:** A heuristic, such as a name pattern, never proves anything.
- **P26:** The settings of the pack work, also when empty, invalid or combined.
- **P27:** PowerShell: one item or none, `$null` in an array, letter case and regular expressions.

## E. Verdict

- **P28:** Passed only when everything the verdict rests on was read and is right.
- **P29:** Failed only for a proven gap, and that wins from a read that failed elsewhere.
- **P30:** Not read is Skipped, an unknown value is Investigate, also in the `catch` block.
- **P31:** Combinations: a gap next to a failed read, a small and a busy tenant, none and very many.

## F. What the user sees

- **P32:** The conclusion claims no more than was proven.
- **P33:** The conclusion, tables, counts and raw data agree.
- **P34:** How to fix matches the cause, the portal path exists, the check passes afterwards and nobody is locked out.
- **P35:** The `.md`, the page in [`checks/`](checks/), test sources, README, CHANGELOG and links are right.
- **P36:** The check only reads, the trace is complete, and run time and memory are acceptable.

## G. Connections between checks

- **P37:** A check that leans on another check takes the right value, passes Skipped and Investigate on, and gives the same result when it runs alone.
- **P38:** The same data gets the same answer in every check.
- **P39:** No advice contradicts another, and the fix for one check does not break another.
- **P40:** Overlap and gaps in the coverage.
- **P41:** Report pages, rollout waves, `Govern` checks and the catalog follow the verdicts correctly.

## H. Quality of the proof

- **P42:** Every verdict has a test that fails when the logic is wrong.
- **P43:** Test data looks like what Graph and the logs really return.
- **P44:** The result is calculated again from raw data in a test tenant, apart from the code of the pack, read only.

## When to review again

- A new or changed check: every pattern for that check.
- A changed helper or list: the patterns for every check that uses it.
- A change at Microsoft in an API, license, log or norm: the patterns that rest on it.

A review says what was not measurable. It does not promise that no faults are left. Results from a tenant are never committed to this repository.

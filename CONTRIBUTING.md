# Contributing

Thanks for looking at CAInventory. Bug reports, questions and pull requests are welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on the approach.
- The pack is read-only by design. A change that writes to a tenant will not be accepted.

## Pull requests

- Keep the change focused. One problem per pull request.
- Commit your change, then validate a clean export of it:

  ```powershell
  $dir = Join-Path ([IO.Path]::GetTempPath()) 'cainventory-pack'
  Remove-Item $dir, "$dir.zip" -Recurse -Force -ErrorAction SilentlyContinue
  git archive --format=zip -o "$dir.zip" HEAD
  Expand-Archive "$dir.zip" -DestinationPath $dir
  Import-Module Maester -MinimumVersion 3.0.0 -Force
  Test-MtPack -Path $dir | Select-Object IsValid, Risk, Errors, Warnings
  ```

  It must show `IsValid` `True`, `Risk` `Low` and no errors or warnings. Validate the export, not your working folder: `Test-MtPack` scans every file in the folder, including local files that git ignores (test results, `maester-config.json`), and can then fail on size or risk. `Test-MtPack` returns the result as an object and does not fail the command, so read the fields.

- Keep test IDs (`MP.CA.Inv.*`) stable. Never reuse an ID.
- If you change behavior that users see, update `README.md` or the matching page in `docs/` in the same pull request. The README is shown on the pack page, under what `maester-pack.guide.json` already shows; do not repeat the guide in it.
- Do not include tenant data, real tenant IDs, user names or output folders in a pull request.

## Technical review

A new or changed check starts with its row in [`docs/test-sources.md`](docs/test-sources.md): purpose, source, and when it is Passed or Failed. Build exactly that. When it is finished, judge it once against the ten points of [`docs/technical-review.md`](docs/technical-review.md).

A check gives Passed or Failed only when that is proven. A missing license is Not applicable (`Skipped`). Everything else is Review required (`Investigate`), with the reason. Do not add code for a situation that the design does not describe.

## Code style

Match the code around your change: comment density, naming and structure. Comments explain the why,
not the what.

## Read a policy in the order of Conditional Access

A grant or session control is the last step of a policy, not the first. Peel a policy off in this order, and stop at the first step where it does not apply:

1. **State:** on, report-only or off.
2. **Who:** the users, groups, roles and guest types it includes and excludes.
3. **Where:** apps, a user action or an authentication context (**Target resources**). A policy for only an authentication context applies when an app or action asks for that context, not at a normal sign-in. A policy with None as target applies nowhere. `Get-CAInvPolicyTarget` reads this step for every check, also whether apps are left out by name or with an application filter.
4. **When:** the conditions, such as platform, location, client app and risk.
5. **What it asks:** the grant and session controls. `Test-CAInvPolicyRequiresControl` decides for every check whether someone can get in without a control. Never compare the operator (AND, OR) in a check yourself.
6. **Does it work there:** some controls only work for some apps, platforms or clients, such as token protection. Elsewhere such a control either blocks the sign-in or does nothing. Read on Microsoft Learn which of the two, and judge that.
7. **Together:** every policy that applies counts at the same time and a block wins. So judge what the policies that are on do together, not each one alone. Also look at what the tenant sets outside a policy: policy plans, the exclusion of account onboarding and recovery from policies for all resources, and the enforcement of baseline scopes. Microsoft documents no way to read that last one, so a check that depends on it says so under **Not proven**.

Within one policy an exclusion wins from an inclusion, and all assignments have to match before the policy applies.

Only then say what it does to someone. So a check that looks for a control, such as a compliant device, first decides where the policy applies. The same goes for a step in **How to fix**: when no policy applies to a requested authentication context, Microsoft Entra ID grants it without a control, so never advise to exclude someone from such a policy without another policy for the same context.

## What a result shows

The report must tell a reader what is wrong and what to do, at a glance.

- **Summary:** the conclusion in one or two short sentences. No lists of names, no setting names and no rules.
- **Tables:** which policies count and why not, then who or what the result is about. Short cells, each fact once.
- **Raw data:** `-Evidence` on every verdict that read something, as the API returned it.
- **How to fix:** `-Fix` on every result, only for the cause that was found, with names from the tenant and at most six steps. Settings go in a table. A result that is not Passed or Failed says why, and how to arrange what is missing.
- **`tests/Test.MP.CA.Inv.<ID>.md`:** the risk, "Not proven" in one sentence, a link to the page of the check, and a short general fix.
- **`docs/checks/<ID>.md`:** the rules: how to read the result, what counts, "Needs" and "Not proven" in full.

`helpers/Fix.ps1` has the building blocks.

## Layout

```text
maester-pack.json         manifest: tests, scopes, settings, connector
maester-pack.guide.json   install, connect, run and settings card on the pack page
README.md                 shown on the pack page under the guide
docs/                     configuration, report pages, tests, technical review, troubleshooting
docs/checks/              one page per test with its rules
config/                   method, strength, KQL and lifecycle maps, rollout waves
connector/                optional CA.Inv.LogAnalytics connector
helpers/                  Graph, ARM and KQL reads, evaluation, report pages
tests/                    Test.MP.CA.Inv.*.ps1 with a matching .md each, suite.json, frameworks/
```

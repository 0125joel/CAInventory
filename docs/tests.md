# Tests

Each test has its own page in [`checks/`](checks/) with what it measures, which policies or settings count, how to read the result, which permissions it needs and what it does not prove.

How the checks are reviewed for technical correctness: [technical review](technical-review.md).

## What a result shows

- **Finding:** the conclusion in one or two sentences, then tables that show which policies count and why, and which users, methods or devices it is about. Under that: what was expected, links to the portal and the raw data.
- **Why it matters:** the risk, what the result does not prove, and a link to the page of the check.
- **How to fix:** only the steps for the cause that was found, with the names from your tenant. When a check could not measure, it says what is missing and how to arrange it.

## Results

- **Passed**: the condition is met and the data was complete. Also when everything was read and the thing that the check looks for does not exist.
- **Failed**: a concrete gap was found.
- **Investigate**: a person has to look, because the data alone does not decide it. Also when Microsoft Graph, Azure or Log Analytics gives an error and the data that decides could not be read; a permission that is missing is named when it is known. Also without a connection to Azure or Log Analytics that the check needs. Also when a check itself hits an unexpected error; the result then says so.
- **Skipped**: a license is missing, so the check does not apply, or the check only lists ("Inventory, not a control."). The result gives the reason. `Condition-12` is also Skipped when Global Secure Access is not in use.

The pack does not pass on incomplete data, and a gap that is proven stays **Failed** when something else could not be read.

## Filtering

Every test carries Maester's metadata:

- **Product** is where you fix a `Failed` result: `entra`, `intune` for `Device-01..06` and `Device-08..11`, or `microsoft-365` for `Condition-16`. `RelatedProduct` names a second product, such as `azure` for the workspace.
- **Tag** holds the family, the wave (`Wave-Emergency`, `Wave-Admins`, `Wave-Users`) and `Rollout` for every wave condition.

```powershell
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Tag 'Wave-Emergency'
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Product intune
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Feature conditional-access
```

`Govern-05` fails when a test lacks product, feature, area or resource type.

## Frameworks and MITRE ATT&CK

Tests reference CIS Microsoft 365 Foundations v7.0.0, CISA SCuBA, NIST SP 800-53 Rev. 5 and Microsoft Cloud Security Benchmark v2 (preview, defined in `tests/frameworks/mcsb-v2.json`).

A reference means the test gives evidence for part of the control, not that the control is met. Mappings follow [Maester's attribute rubric](https://maester.dev/docs/writing-tests/attribute-rubric). Examples: `Condition-10` checks a block for both legacy client types for every user, not that no legacy protocol can be used; `Condition-07` checks the device code flow block for the users at run time, not that it stays in place. An ATT&CK technique is one the check addresses, not evidence of an attack.

## Notes per area

- **Method matrix (`Auth-05..07`)**: Graph method names are mapped in `config/policy-method-mode-map.json`, sign-in values in `config/kql-auth-method-map.json`. The three checks only list, so they give no verdict. Unknown values are named, and nothing is then called unused. Periods in which Log Analytics misses sign-ins are read from Graph where Graph still keeps them; the result names the periods that are missing.
- **App protection (`Device-11`)**: report-only policies count, disabled ones do not, deleted groups count as empty. Disabled user accounts are not counted as target. Assignment filters are not evaluated.
- **Log window (`Evidence-04..06`)**: uses the retention of the `SigninLogs` table. Retention and diagnostic settings do not prove that every log arrived; `Evidence-10` looks for gaps.
- **Emergency accounts (`Emergency-01..10`)**: need `EmergencyAccountUpn` or `EmergencyAccountId`. An account without sign-in activity counts as never signed in. `Emergency-10` reads the alert rules of the workspace that gets the sign-in logs; an alert in another tool is confirmed in `ManualConfirmations`.
- **Lifecycle (`Govern-04`)**: lists Microsoft lifecycle dates. Whether each one affects the tenant shows in the related checks.
- **Downloads on unmanaged devices (`Condition-17`)**: Graph does not return the settings in Defender for Cloud Apps, SharePoint and Exchange. Such a restriction gives `Investigate` until you record a review in `ManualConfirmations`.
- **Extra facts from the logs (`Condition-13`, `Condition-15`, `Condition-17`, `Device-13`, `Device-14`, `Evidence-09`)**: optional. They add one sentence from the `SigninLogs` or `CloudAppEvents` table and never change the result.
- **Legacy sign-ins (`Condition-11`)**: the same sign-ins as `Condition-09`. It shows a breakdown only, with the first 200 rows.

## Sources

For every check, the purpose and the source that decides its verdict (Microsoft best practice, Zero Trust, CIS) are listed in [test sources](test-sources.md).

# Contributing

Thanks for looking at CAInventory. Bug reports, questions and pull requests are welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on the approach.
- The pack is read-only by design. A change that writes to a tenant will not be accepted.

## Pull requests

- Keep the change focused. One problem per pull request.
- Validate the pack:

  ```powershell
  Import-Module Maester -MinimumVersion 3.0.0 -Force
  Test-MtPack -Path .
  ```

  It must stay valid with `Low` risk and no errors or warnings.

- Keep test IDs (`MP.CA.Inv.*`) stable. Never reuse an ID.
- If you change behavior that users see, update `README.md` or the matching page in `docs/` in the same pull request. The README is shown on the pack page, under what `maester-pack.guide.json` already shows; do not repeat the guide in it.
- Do not include tenant data, real tenant IDs, user names or output folders in a pull request.

## Code style

Match the code around your change: comment density, naming and structure. Comments explain the why,
not the what.

## Layout

```text
maester-pack.json         manifest: tests, scopes, settings, connector
maester-pack.guide.json   install, connect, run and settings card on the pack page
README.md                 shown on the pack page under the guide
docs/                     configuration, report pages, tests, troubleshooting
config/                   method, strength, KQL and lifecycle maps, rollout waves
connector/                optional CA.Inv.LogAnalytics connector
helpers/                  Graph, ARM and KQL reads, evaluation, report pages
tests/                    Test.MP.CA.Inv.*.ps1 with a matching .md each, suite.json, frameworks/
```

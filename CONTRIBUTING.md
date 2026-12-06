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
- If you change behavior that users see, update `README.md` in the same pull request.
- Do not include tenant data, real tenant IDs, user names or output folders in a pull request.

## Code style

Match the code around your change: comment density, naming and structure. Comments explain the why,
not the what.

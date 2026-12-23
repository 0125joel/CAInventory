Tests the check catalog itself, in two parts. First: does every native test carry a CheckId that appears in the catalog, with the same title and severity and with its product, feature, area and resource type declared, and does every catalog entry have a native test? An id without a catalog entry has no title, description, or source and is unexplainable to the reader. Second part: is the catalog's own taxonomy correct? Every section prefix must be in sections.json, every category in categories.json and every layer in layers.json. This is a check on the module itself, not on the tenant.

**How to read the result**
- **Passed:** the catalog and taxonomy files and the native test definitions show no issues.
- **Investigate:** a source catalog or taxonomy is empty, no native tests are found, or the files cannot be read.
- **Failed:** the table lists each problem. Problems include an unknown section prefix, category or layer, a duplicate or missing catalog entry, a test whose ID, title or severity differs from the catalog, or a test without a known product (where the fix is made), feature, area or resource type.

**Needs:** the shipped checkids, sections, categories and layers configuration and the native test files. No Graph, ARM or Log Analytics, and no Maester settings.

**Not proven:** only native test definitions are checked, not the tenant.

## How to fix

This is about the pack itself. Nothing in your tenant is wrong.

- **You use the pack as it was released:** install it again, or update it to the latest version. If the result stays Failed, report it to the maintainers of the pack.
- **You changed the pack:** the table names each problem. Make the id, title and severity in the test the same as in `config/checkids.json`, and use only sections, categories and layers that exist in `config/`.

<!--- Results --->
%TestResult%

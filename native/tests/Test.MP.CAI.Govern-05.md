Tests the check catalog itself, in two parts. First: does every finding from this run carry a CheckId that appears in the catalog? A record with an unknown id shows up in the report with no title, description, or source, and is unexplainable to the reader; that happens when a check is removed from the catalog while the collector that writes it stays in place. Second part: is the catalog's own taxonomy correct? Every section prefix must be in sections.json, every category in categories.json, every alias must point to an existing check, and a retired number may never come back. This is a check on the module itself, not on the tenant.

<!--- Results --->
%TestResult%

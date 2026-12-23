Checks the lifecycle dates from config/lifecycle-dates.json against the run date. Conditional Access relies on functionality Microsoft retires on fixed dates; a setup that is right today can stop working on such a date. A date that has passed counts only when a related check fails in this tenant, so you are not warned about something that does not affect you. Upcoming dates within six months are treated the same way.

**How to read the result**
- **Passed:** the catalog was reviewed within 180 days, and no lifecycle date in the catalog has passed or falls within the configured warning window, or no related check fails for the ones that do.
- **Skipped:** a related check of a change gave no verdict, for example because its data could not be read, and no related check failed for any other change.
- **Failed:** one or more dates have passed or fall within the window, and a related check fails in this tenant. The table shows each change, whether a related check failed (Yes, No, or Not known with the checks that gave no verdict), its related checks and how many days away it is.
- **Investigate:** the lifecycle catalog is missing, empty, or has invalid or incomplete items. Also when the catalog has no review date (`reviewedOn`) or one older than 180 days before the run date: a person must check Microsoft Learn for new dates and record the review. A proven failed related check still shows as Failed.

**Needs:** `config/lifecycle-dates.json` with `reviewedOn`, the shipped check catalog configuration, and whatever the related checks need. A related check that already ran is not run again.

**Not proven:** only the catalog's dates are checked, and applicability is only as good as the related checks.

## How to fix

**Failed:** the table shows each Microsoft change and the related check that failed. Fix that check. This one then passes too.

**Skipped:** a related check gave no verdict. Look at why in that check, solve it and run the test again.

**Investigate:** the list of dates in the pack was not checked recently. Update the pack to the latest version. If there is no newer version, look at Microsoft Learn for the dates yourself, and report it to the maintainers of the pack.

<!--- Results --->
%TestResult%

Checks the lifecycle dates from config/lifecycle-dates.json against the run date. Conditional Access relies on functionality Microsoft retires on fixed dates; an assessment that doesn't know those dates recommends a setup that breaks within a year. A date that has passed only becomes a gap once the linked checks show the topic is still relevant in this tenant, so a customer doesn't get warned about something that doesn't affect them. Upcoming dates within six months are treated the same way.

**How to read the result**
- **Passed:** no lifecycle date in the catalog has passed or falls within the configured warning window, or no related check fails for the ones that do.
- **Skipped:** a related check of a change gave no verdict, for example because its data could not be read, and no related check failed for any other change.
- **Failed:** one or more dates have passed or fall within the window, and a related check fails in this tenant. The table shows each change, whether a related check failed (Yes, No, or Not known with the checks that gave no verdict), its related checks and how many days away it is.
- **Investigate:** the lifecycle catalog is missing, empty, or has invalid or incomplete items.

**Needs:** the shipped lifecycle-dates and check catalog configuration, and whatever the related checks need. A related check that already ran is not run again.

**Not proven:** only the catalog's dates are checked, and applicability is only as good as the related checks.

<!--- Results --->
%TestResult%

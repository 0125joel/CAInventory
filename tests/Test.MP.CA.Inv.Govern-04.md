Checks the lifecycle dates from config/lifecycle-dates.json against the run date. Conditional Access relies on functionality Microsoft retires on fixed dates; an assessment that doesn't know those dates recommends a setup that breaks within a year. A date that has passed only becomes a gap once the linked checks show the topic is still relevant in this tenant, so a customer doesn't get warned about something that doesn't affect them. Upcoming dates within six months become a review point.

**Review question:** Does this expiring functionality affect your setup?

**How to read the result**
- **Passed:** no lifecycle date in the catalog has passed or falls within the configured warning window.
- **Investigate:** one or more dates have passed or fall within the window (the table shows each change, its related checks and how many days away it is); the lifecycle catalog is missing, empty, or has invalid or incomplete items.

**Needs:** the shipped lifecycle-dates and check catalog configuration only. No Graph, ARM or Log Analytics, and no Maester settings.

**Not proven:** only the catalog's dates are checked; applicability to the tenant is not established.

<!--- Results --->
%TestResult%

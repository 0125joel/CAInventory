# Govern-04: No impact from expiring Microsoft functionality

Checks the lifecycle dates from config/lifecycle-dates.json against the run date. Conditional Access relies on functionality Microsoft retires on fixed dates; a setup that is right today can stop working on such a date. A date that has passed counts only when a related check fails in this tenant, so you are not warned about something that does not affect you. Upcoming dates within six months are treated the same way.

**How to read the result**
- **Passed:** the catalog was reviewed within 180 days, and no lifecycle date in the catalog has passed or falls within the configured warning window, or no related check fails for the ones that do. As long as a change that only has checks that list facts has passed or falls within the window, the result is Skipped at best. A change whose related checks all say **Nothing to judge** is shown as such in the table, and is not counted as passed.
- **Skipped:** a related check of a change gave no verdict, for example because its data could not be read, and no related check failed for any other change. A check that only lists facts, such as Identity-17, never gives a verdict and does not count here, unless a change has no other related check. That is so for the retirement of SMS and voice, and for the passkeys that Microsoft turns on for users of SMS and voice: no check judges those, so read the facts of the related checks yourself. The result counts these changes apart.
- **Skipped with reason Nothing to judge:** every change in the window has only related checks that say Nothing to judge. Nothing in this tenant is judged, so there is nothing to fix.
- **Failed:** one or more dates have passed or fall within the window, and a related check fails in this tenant. The table shows each change, whether a related check failed (Yes, No, or Not known with the checks that gave no verdict), its related checks and how many days away it is.
- **Investigate:** the lifecycle catalog is missing, empty, or has invalid or incomplete items. Also when the catalog has no review date (`reviewedOn`) or one older than 180 days before the run date: a person must check Microsoft Learn for new dates and record the review. A proven failed related check still shows as Failed, with the stale catalog as a note.

**Needs:** `config/lifecycle-dates.json` with `reviewedOn`, the shipped check catalog configuration, and whatever the related checks need. A related check that already ran is not run again.

**Not proven:** only the catalog's dates are checked, and applicability is only as good as the related checks. A related check that is Skipped without the Nothing to judge mark is not measured: it shows as Not known.

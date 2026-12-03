Compares per platform who falls under a CA policy that enforces app protection with who falls under an assigned app protection policy. Where Device-09 only checks whether a policy exists and whether something is assigned, this check counts whether the target audience is actually covered: a policy on all users next to a policy only assigned to a pilot group blocks everyone outside it on iOS and Android. The criterion isn't equality of groups but coverage in one direction, since broader policy than the CA scope is fine. Policies with 'one of the selected controls' don't count, except in the migration state where only approved client app remains as the alternative. Role-based targeting and nested groups cannot be expanded with certainty and therefore yield Review required instead of a hard verdict.

**Review question:** Do all users of this CA policy fall under an app protection policy?

<!--- Results --->
%TestResult%

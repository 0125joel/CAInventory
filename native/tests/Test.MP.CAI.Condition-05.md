Resilience defaults are on by default on every Conditional Access policy and keep existing sessions working during an outage of the primary authentication service. Microsoft recommends leaving them on. Turning them off on a policy targeted at a group or role reduces resilience for the whole tenant, not just that target audience, and the effect can't be tested in advance: there's no dry run via the Backup Authentication Service. That hits exactly the scenario emergency accounts exist for.

<!--- Results --->
%TestResult%

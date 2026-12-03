Only when Condition-09 actually finds legacy usage: pulls a breakdown via Log Analytics (KQL) of which users, apps, and device types use legacy authentication, so you know who needs to migrate first before you block legacy auth. Uses the exact same legacy clientApp list as Condition-09. Requires an Azure context (on by default, turn off with -SkipAzure) and a discovered Log Analytics workspace; without that context this check is skipped (no record).

<!--- Results --->
%TestResult%

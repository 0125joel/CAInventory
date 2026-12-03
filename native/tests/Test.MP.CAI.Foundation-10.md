Microsoft creates Conditional Access policies in the tenant itself, in report-only, and turns them on by itself no less than 30 days later unless you set them to Off. They cannot be renamed or deleted; you can only adjust the state and the exclusions. This check inventories them and tests whether the emergency accounts are excluded, so your own CA rollout doesn't get overtaken partway through by policy the customer didn't turn on themselves. Baseline security mode policies are labeled separately: those are created by the administrator and don't turn on by themselves. Note that Graph has no field that marks a managed policy; recognition relies on the name prefix Microsoft documents.

**Review question:** Do you want to leave this Microsoft-managed policy as is?

<!--- Results --->
%TestResult%

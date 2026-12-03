Checks whether security defaults are on. Security defaults and Conditional Access are mutually exclusive: if the defaults are on, your CA policies are not active. That makes it the most binary blocker in the whole model, since there is no scenario where a CA go-live succeeds while the defaults are on. The defaults must therefore be off before you cut over; this counts as a hard precondition for the go-live gate.

<!--- Results --->
%TestResult%

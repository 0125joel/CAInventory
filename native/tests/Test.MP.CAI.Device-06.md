If a device doesn't report its compliance status within the configured period, Intune treats it as not compliant. The default is 30 days and it's settable from 1 to 120. A long period undermines 'require compliant device' the same way a missing secure-by-default setting does: a device that has reported nothing for months still counts as compliant and is simply let through.

**Review question:** Is this compliance status validity period acceptable?

<!--- Results --->
%TestResult%

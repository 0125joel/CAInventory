function Test-MpCAInvEvidence01 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-01',Title='Sign-in logs',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $history = Read-CAInvSignInHistory
        $signins = @($history.Rows)
        if ($signins.Count -eq 0) {
            $fix = Format-CAInvFix -Goal 'get interactive sign-ins to summarize.' -Steps @(
                'Check that the tenant has Entra ID P1 and that `CAInventory.LookbackDays` is right.'
                'Run the test again.'
            )
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'No interactive sign-ins were returned, so there is nothing to summarize.' -Fact (Add-CAInvNotReadFact -History $history) -Evidence ([pscustomobject]@{ SignIns = $signins }) -Fix $fix
        }
        $missing = @($signins | Where-Object { $null -eq (Get-CAInvProperty $_ 'status.errorCode') })
        if ($missing.Count -gt 0) {
            $sample = @(ConvertTo-CAInvSignInEvidence -Rows @($missing | Select-Object -First 5))
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$(Format-CAInvCount (Measure-CAInvSignIn $missing) 'sign-in') $(if ((Measure-CAInvSignIn $missing) -eq 1) { 'has' } else { 'have' }) no status code, so failed sign-ins cannot be counted reliably." -Fact (Add-CAInvNotReadFact -History $history) -Evidence $sample -Fix (Format-CAInvFix -Goal 'get a status code for every sign-in.' -Steps 'Look up such a sign-in under **Entra ID** > **Monitoring & health** > **Sign-in logs** and check whether it shows a status.', 'Run the test again.')
        }
        $failed = @($signins | Where-Object { (Get-CAInvProperty $_ 'status.errorCode') -ne 0 })
        $applied = @($signins | Where-Object {
            @(@(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()) | Where-Object { $_.result -in @('success', 'failure') }).Count -gt 0
        })
        # Graph leaves the policies out of every row for an account that may not read them. That is no 0.
        $returned = @($(if ($history.Recent.Count -gt 0) { $history.Recent } else { $signins }) | Where-Object { @(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()).Count -gt 0 }).Count -gt 0
        $facts = Add-CAInvNotReadFact -History $history -Policy
        if (-not $returned) { $facts['Decisions'] = 'No sign-in shows a policy. Graph leaves these results out when the account that runs Maester may not read policies: it needs `Policy.Read.All`, and a user also a role such as Security Reader. A tenant without policies looks the same.' }
        $rows = @(
            [pscustomobject]@{ Measure = 'Interactive sign-ins'; Count = (Measure-CAInvSignIn $signins) }
            [pscustomobject]@{ Measure = 'Failed'; Count = (Measure-CAInvSignIn $failed) }
            [pscustomobject]@{ Measure = 'With a Conditional Access decision'; Count = $(if ($returned) { Measure-CAInvSignIn $applied } else { 'Not returned' }) }
        )
        # The log can hold thousands of rows: the raw data keeps the failures per error code and a few of them.
        $codes = @($failed | Group-Object { [string](Get-CAInvProperty $_ 'status.errorCode') } | ForEach-Object {
            [pscustomobject]@{ errorCode = $_.Name; signIns = (Measure-CAInvSignIn @($_.Group)) }
        } | Sort-Object signIns -Descending)
        $raw = [pscustomobject]@{ FailedByErrorCode = $codes; FailedSample = @(ConvertTo-CAInvSignInEvidence -Rows @($failed | Select-Object -First 10)) }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$(Format-CAInvCount (Measure-CAInvSignIn $signins) 'interactive sign-in') in $($history.Period), $(Measure-CAInvSignIn $failed) failed." -Table $rows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. For sign-ins without Conditional Access, see `MP.CA.Inv.Evidence-02`.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Sign-in logs could not be read: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'AuditLog.Read.All') }
}

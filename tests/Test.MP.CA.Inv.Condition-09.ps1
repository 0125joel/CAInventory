function Test-MpCAInvCondition09 {
    [MaesterTest(Id='MP.CA.Inv.Condition-09',Title='No sign-ins with legacy authentication',Product='entra',Feature='monitoring',Area='authentication',ResourceType='User',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $history = Read-CAInvSignInHistory
        $signins = @($history.Rows)
        $impactDays = [int](Get-MtSetting -Name 'CAInventory.ImpactLookbackDays' -Default 14)
        if ($impactDays -lt 1 -or $impactDays -gt 30) { throw 'CAInventory.ImpactLookbackDays must be a whole number of days between 1 and 30.' }
        # Microsoft Learn (Block legacy authentication with Conditional Access, step 5) also checks the non-interactive sign-ins.
        $nonInteractive = @()
        $nonInteractiveError = $null
        $nonInteractiveEmpty = $false
        try {
            $read = Read-CAInvLegacyNonInteractiveSignIn -Days $impactDays
            $nonInteractive = @($read.Rows)
            $nonInteractiveEmpty = -not $read.HasData
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $nonInteractiveError = $_.Exception.Message
            $nonInteractive = @()
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        $legacyNon = @(Get-CAInvSuccessfulLegacySignIn -SignIn $nonInteractive)
        $legacyAll = @($legacy) + @($legacyNon)
        $read = [pscustomobject]@{ interactiveSignIns = (Measure-CAInvSignIn $signins); interactivePeriod = $history.Period; nonInteractiveDays = $impactDays; nonInteractiveLegacySignIns = (Measure-CAInvSignIn $nonInteractive); nonInteractiveError = $nonInteractiveError }
        if ($legacyAll.Count -gt 0) {
            $rows = @(
                @($legacy | ForEach-Object { [pscustomobject]@{ Log = 'Interactive'; Client = [string](Get-CAInvProperty $_ 'clientAppUsed' ''); Event = $_ } }) +
                @($legacyNon | ForEach-Object { [pscustomobject]@{ Log = 'Non-interactive'; Client = [string](Get-CAInvProperty $_ 'clientAppUsed' ''); Event = $_ } })
            ) | Group-Object Log, Client | ForEach-Object {
                [pscustomobject]@{
                    Log          = $_.Group[0].Log
                    'Client app' = $_.Group[0].Client
                    'Sign-ins'   = Measure-CAInvSignIn @($_.Group | ForEach-Object { $_.Event })
                    Users        = @($_.Group | ForEach-Object { [string](Get-CAInvProperty $_.Event 'userPrincipalName' '') } | Where-Object { $_ } | Select-Object -Unique).Count
                }
            } | Sort-Object { $_.'Sign-ins' } -Descending
            $userRows = @($legacyAll | Where-Object { Get-CAInvProperty $_ 'userPrincipalName' '' } | Group-Object { [string](Get-CAInvProperty $_ 'userPrincipalName' '') } | ForEach-Object {
                [pscustomobject]@{
                    User          = $_.Name
                    'Client apps' = @($_.Group | ForEach-Object { [string](Get-CAInvProperty $_ 'clientAppUsed' '') } | Sort-Object -Unique) -join ', '
                    'Sign-ins'    = Measure-CAInvSignIn @($_.Group)
                }
            } | Sort-Object { $_.'Sign-ins' } -Descending)
            $users = @($legacyAll | Where-Object { Get-CAInvProperty $_ 'userId' '' } | Group-Object { [string](Get-CAInvProperty $_ 'userId' '') } | ForEach-Object {
                [pscustomobject]@{ id = $_.Name; displayName = [string](Get-CAInvProperty $_.Group[0] 'userPrincipalName' $_.Name) }
            })
            $userCount = @($legacyAll | ForEach-Object { [string](Get-CAInvProperty $_ 'userPrincipalName' '') } | Where-Object { $_ } | Select-Object -Unique).Count
            $total = (Measure-CAInvSignIn $legacy) + (Measure-CAInvSignIn $legacyNon)
            $summary = "$(Format-CAInvCount $total 'successful sign-in') by $(Format-CAInvCount $userCount 'user') came from legacy clients, which cannot do MFA."
            $facts = [ordered]@{ 'Window' = "Interactive log: $($history.Period). Non-interactive log: last $impactDays days." }
            if ($nonInteractiveError) { $facts['Not read'] = "The non-interactive sign-ins: $nonInteractiveError" }
            $fix = Format-CAInvFix -Goal "move $(if ($userRows.Count -gt 0) { Format-CAInvFixName @($userRows | ForEach-Object User) } else { 'the users and apps in the table' }) to modern authentication, then block legacy authentication." -Steps @(
                'Look in `MP.CA.Inv.Condition-11` which users, apps and devices still use a legacy client.'
                'An old Outlook or mail app: use a version with modern authentication, or Outlook for mobile or the web.'
                'A printer, scanner or application that sends mail: use a method that supports OAuth, or a mail relay.'
                'An unknown user or place: treat it as a possible attack. Reset the password and look at the sign-ins.'
                'Then block legacy authentication (`MP.CA.Inv.Condition-10`).'
            ) -WatchOut @(
                'Blocking legacy authentication before these users and apps moved stops their mail.'
                'Old sign-ins stay in the log: this check passes when they fall outside the window.'
            ) -Link ([ordered]@{ 'Block legacy authentication' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication' })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -UserTable $userRows -Fact (Add-CAInvNotReadFact -History $history -Fact $facts) -Expected 'No successful sign-in uses a legacy client.' -AffectedObjects $users -AffectedObjectType Users -Evidence @(ConvertTo-CAInvSignInEvidence $legacyAll) -Fix $fix
        }
        # An empty interactive log proves nothing, but a legacy sign-in in the other log does, so that one was read first.
        if ($signins.Count -eq 0) {
            $fix = Format-CAInvFix -Goal 'let the check see sign-ins.' -Steps @(
                'Check that the tenant has Microsoft Entra ID P1, and give the account or app that runs Maester `AuditLog.Read.All`.'
                'Run the test again.'
            )
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-in data' -Summary 'No interactive sign-ins were returned, so legacy authentication use cannot be checked.' -Fact (Add-CAInvNotReadFact -History $history) -Evidence $read -Fix $fix
        }
        if ($nonInteractiveError) {
            return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary "No interactive legacy sign-in in $($history.Period), but the non-interactive sign-ins could not be read, so legacy use is not fully checked." -Fact (Add-CAInvNotReadFact -History $history -Fact ([ordered]@{ 'Read error' = $nonInteractiveError })) -Evidence $read -Fix (Get-CAInvLegacyFix -Permission 'AuditLog.Read.All')
        }
        if ($nonInteractiveEmpty) {
            return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "No interactive legacy sign-in in $($history.Period), but the non-interactive log of the last $impactDays days is empty, so legacy use is not fully checked." -Fact (Add-CAInvNotReadFact -History $history) -Evidence $read -Fix 'Nothing to fix: the non-interactive log returned no sign-ins to judge. Run the test again after users have signed in.'
        }
        $clients = @(Get-CAInvLegacyClientApp)
        $failed = Measure-CAInvSignIn @(@($signins) + @($nonInteractive) | Where-Object { ([string](Get-CAInvProperty $_ 'clientAppUsed' '')).Trim() -in $clients })
        $facts = [ordered]@{ 'Logs read' = "$(Format-CAInvCount (Measure-CAInvSignIn $signins) 'interactive sign-in') in $($history.Period), and the non-interactive log of the last $impactDays days." }
        if ($failed -gt 0) { $facts['Failed attempts'] = "$(Format-CAInvCount $failed 'attempt') with a legacy client failed and gave no access. An old app can cause that, or someone who tries passwords." }
        Complete-CAInvTest -Passed $true -Summary "No legacy client signed in successfully in $($history.Period)." -Fact (Add-CAInvNotReadFact -History $history -Fact $facts) -Evidence $read -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication usage could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvLegacyFix -Message $_.Exception.Message -Permission 'AuditLog.Read.All') }
}

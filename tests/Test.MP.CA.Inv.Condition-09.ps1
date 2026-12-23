function Test-MpCAInvCondition09 {
    [MaesterTest(Id='MP.CA.Inv.Condition-09',Title='No sign-ins with legacy authentication',Product='entra',Feature='monitoring',Area='authentication',ResourceType='User',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-in data' -Summary 'No sign-ins were returned, so legacy authentication use cannot be checked.'
        }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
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
            $users = @($legacyAll | Where-Object { Get-CAInvProperty $_ 'userId' '' } | Group-Object { [string](Get-CAInvProperty $_ 'userId' '') } | ForEach-Object {
                [pscustomobject]@{ id = $_.Name; displayName = [string](Get-CAInvProperty $_.Group[0] 'userPrincipalName' $_.Name) }
            })
            $userCount = @($legacyAll | ForEach-Object { [string](Get-CAInvProperty $_ 'userPrincipalName' '') } | Where-Object { $_ } | Select-Object -Unique).Count
            $total = (Measure-CAInvSignIn $legacy) + (Measure-CAInvSignIn $legacyNon)
            $summary = "$(Format-CAInvCount $total 'successful sign-in') came from legacy clients, by $(Format-CAInvCount $userCount 'user'). Legacy clients cannot do MFA, so these sign-ins skip it (interactive log: last $days days; non-interactive log: last $impactDays days)."
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'No successful sign-in uses a legacy client. Move these users and apps to modern authentication, then block legacy authentication.' -AffectedObjects $users -AffectedObjectType Users -Evidence @(ConvertTo-CAInvSignInEvidence $legacyAll)
        }
        if ($nonInteractiveError) {
            return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary "No interactive sign-in in the last $days days came from a legacy client, but the non-interactive sign-ins could not be read ($nonInteractiveError), so legacy use is not fully checked."
        }
        if ($nonInteractiveEmpty) {
            return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "No interactive sign-in in the last $days days came from a legacy client, but the non-interactive log returned no sign-ins for the last $impactDays days, so legacy use is not fully checked."
        }
        Complete-CAInvTest -Passed $true -Summary "None of the $(Format-CAInvCount (Measure-CAInvSignIn $signins) 'sign-in') in the last $days days came from a legacy client, and no legacy client signed in successfully in the non-interactive log of the last $impactDays days."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication usage could not be assessed: $($_.Exception.Message)" }
}

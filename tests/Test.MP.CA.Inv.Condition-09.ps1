function Test-MpCAInvCondition09 {
    [MaesterTest(Id='MP.CA.Inv.Condition-09',Title='Legacy authentication usage',Product='entra',Feature='monitoring',Area='authentication',ResourceType='User',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-in data' -Summary 'No sign-ins were returned, so legacy authentication use cannot be checked.'
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            $rows = @($legacy | Group-Object { [string](Get-CAInvProperty $_ 'clientAppUsed' '') } | Sort-Object { Measure-CAInvSignIn $_.Group } -Descending | ForEach-Object {
                [pscustomobject]@{
                    'Client app' = $_.Name
                    'Sign-ins'   = Measure-CAInvSignIn $_.Group
                    Users        = @($_.Group | ForEach-Object { [string](Get-CAInvProperty $_ 'userPrincipalName' '') } | Where-Object { $_ } | Select-Object -Unique).Count
                }
            })
            $users = @($legacy | Where-Object { Get-CAInvProperty $_ 'userId' '' } | Group-Object { [string](Get-CAInvProperty $_ 'userId' '') } | ForEach-Object {
                [pscustomobject]@{ id = $_.Name; displayName = [string](Get-CAInvProperty $_.Group[0] 'userPrincipalName' $_.Name) }
            })
            $userCount = @($legacy | ForEach-Object { [string](Get-CAInvProperty $_ 'userPrincipalName' '') } | Where-Object { $_ } | Select-Object -Unique).Count
            $summary = "$(Format-CAInvCount (Measure-CAInvSignIn $legacy) 'successful sign-in') came from legacy clients, by $(Format-CAInvCount $userCount 'user'). Legacy clients cannot do MFA, so these sign-ins skip it."
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'No successful sign-in uses a legacy client. Move these users and apps to modern authentication, then block legacy authentication.' -AffectedObjects $users -AffectedObjectType Users -Evidence @(ConvertTo-CAInvSignInEvidence $legacy)
        }
        Complete-CAInvTest -Passed $true -Summary "None of the $(Format-CAInvCount (Measure-CAInvSignIn $signins) 'sign-in') in the log came from a legacy client."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication usage could not be assessed: $($_.Exception.Message)" }
}

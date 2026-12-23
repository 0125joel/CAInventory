function Test-MpCAInvEvidence07 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-07',Title='Risky users',Product='entra',Feature='identity-protection',Area='logging-and-detection',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 was not detected, so risky users are not available.' }
        $users = @(Read-CAInvGraph 'identityProtection/riskyUsers')
        $unknown = @($users | Where-Object { [string]::IsNullOrWhiteSpace([string](Get-CAInvProperty $_ 'riskState' '')) })
        function Get-RiskyRow($User) {
            [pscustomobject]@{
                User         = [string](Get-CAInvProperty $User 'userPrincipalName' '')
                'Risk level' = [string](Get-CAInvProperty $User 'riskLevel' '')
                'Risk state' = [string](Get-CAInvProperty $User 'riskState' '')
                'Updated'    = [string](Get-CAInvProperty $User 'riskLastUpdatedDateTime' '')
            }
        }
        function Get-RiskyObject($User) { [pscustomobject]@{ id = [string]$User.id; displayName = [string](Get-CAInvProperty $User 'userPrincipalName' $User.id) } }
        if ($unknown.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $unknown.Count 'risky user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) no risk state, so the list of active risk is incomplete." -Table @($unknown | ForEach-Object { Get-RiskyRow $_ }) -Expected 'Every risky user has a risk state.' -AffectedObjects @($unknown | ForEach-Object { Get-RiskyObject $_ }) -AffectedObjectType Users
        }
        # Confirming a user safe removes the risk (Microsoft Learn, risky user report).
        $active = @($users | Where-Object { $_.riskState -notin @('none', 'dismissed', 'remediated', 'confirmedSafe') })
        if ($active.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $active.Count 'user') $(if ($active.Count -eq 1) { 'has' } else { 'have' }) active risk and still $(if ($active.Count -eq 1) { 'needs' } else { 'need' }) to be investigated." -Table @($active | ForEach-Object { Get-RiskyRow $_ }) -Expected 'Every risky user is investigated and then remediated, dismissed or confirmed safe.' -AffectedObjects @($active | ForEach-Object { Get-RiskyObject $_ }) -AffectedObjectType Users -Evidence $active
        }
        Complete-CAInvTest -Passed $true -Summary 'No user has active risk.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky users could not be assessed: $($_.Exception.Message)" }
}

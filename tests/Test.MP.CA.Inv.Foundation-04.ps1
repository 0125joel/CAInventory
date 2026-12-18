function Test-MpCAInvFoundation04 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-04',Title='Legacy per-user MFA',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',LongRunning=$true,Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-turn-off-per-user-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,accountEnabled')
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No users were returned, so legacy per-user MFA could not be checked.'
        }
        $targets = @($users | Where-Object { $_.userType -eq 'Member' -and $_.accountEnabled -eq $true })
        if ($targets.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No enabled member accounts were found, so there is nothing to check.'
        }
        $legacy = [System.Collections.Generic.List[object]]::new()
        $unmeasured = [System.Collections.Generic.List[object]]::new()
        foreach ($user in $targets) {
            try {
                if (-not $user.id) { throw 'User ID is missing.' }
                $id = [uri]::EscapeDataString([string]$user.id)
                $result = @(Read-CAInvGraph "users/$id/authentication/requirements" -ApiVersion beta)
                if ($result.Count -ne 1) { throw 'Authentication requirements did not return exactly one object.' }
                $state = [string](Get-CAInvProperty $result[0] 'perUserMfaState' '')
                if ($state -notin @('disabled', 'enabled', 'enforced')) { throw "Unknown per-user MFA state '$state'." }
                if ($state -in @('enabled', 'enforced')) {
                    $legacy.Add([pscustomobject]@{ Id = $user.id; UserPrincipalName = $user.userPrincipalName; State = $state })
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unmeasured.Add([pscustomobject]@{ Id = $user.id; UserPrincipalName = $user.userPrincipalName; Reason = $_.Exception.Message })
            }
        }
        if ($legacy.Count -gt 0) {
            $rows = @($legacy | Sort-Object UserPrincipalName | ForEach-Object {
                [pscustomobject]@{ User = $_.UserPrincipalName; 'Per-user MFA' = if ($_.State -eq 'enforced') { 'Enforced' } else { 'Enabled' } }
            })
            $affected = @($legacy | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
            $skippedText = if ($unmeasured.Count -gt 0) { " $(Format-CAInvCount $unmeasured.Count 'other account') could not be checked." } else { '' }
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $legacy.Count 'enabled member') $(if ($legacy.Count -eq 1) { 'uses' } else { 'use' }) legacy per-user MFA, which clashes with Conditional Access MFA and causes double prompts.$skippedText" -Table $rows -Expected 'No account uses legacy per-user MFA. Turn it off per user and let Conditional Access enforce MFA.' -AffectedObjects $affected -AffectedObjectType Users -Evidence ($legacy.ToArray() + $unmeasured.ToArray())
        }
        if ($unmeasured.Count -gt 0) {
            $rows = @($unmeasured | Sort-Object UserPrincipalName | ForEach-Object { [pscustomobject]@{ User = $_.UserPrincipalName; 'Why it could not be checked' = $_.Reason } })
            $affected = @($unmeasured | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
            return Complete-CAInvTest -Skipped -Summary "$($unmeasured.Count) of $(Format-CAInvCount $targets.Count 'enabled member') could not be checked, so legacy per-user MFA cannot be ruled out." -Table $rows -Expected 'Every enabled member can be checked. Fix the cause shown and run the test again.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $unmeasured.ToArray()
        }
        Complete-CAInvTest -Passed $true -Summary "None of the $(Format-CAInvCount $targets.Count 'enabled member') uses legacy per-user MFA."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Per-user MFA could not be assessed: $($_.Exception.Message)" }
}

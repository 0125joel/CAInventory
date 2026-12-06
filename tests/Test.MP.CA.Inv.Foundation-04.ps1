function Test-MpCAInvFoundation04 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-04',Title='Legacy per-user MFA',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',LongRunning=$true,Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-turn-off-per-user-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,accountEnabled')
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No users were returned; population availability is not established.'
        }
        $targets = @($users | Where-Object { $_.userType -eq 'Member' -and $_.accountEnabled -eq $true })
        if ($targets.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No enabled member accounts were found; per-user MFA is not applicable.'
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
                $unmeasured.Add([pscustomobject]@{ Id = $user.id; Reason = $_.Exception.Message })
            }
        }
        if ($legacy.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$($legacy.Count) enabled members use legacy per-user MFA; $($unmeasured.Count) accounts were not assessed." -Evidence ($legacy.ToArray() + $unmeasured.ToArray())
        }
        if ($unmeasured.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($unmeasured.Count) of $($targets.Count) accounts could not be assessed; absence of legacy MFA is not established." -Evidence $unmeasured.ToArray()
        }
        Complete-CAInvTest -Passed $true -Summary "No legacy per-user MFA found among $($targets.Count) enabled members."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Per-user MFA could not be assessed: $($_.Exception.Message)" }
}

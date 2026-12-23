function Test-MpCAInvFoundation04 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-04',Title='Legacy per-user MFA',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',LongRunning=$true,Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-turn-off-per-user-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,accountEnabled')
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No users were returned, so legacy per-user MFA could not be checked.' -Fix (Get-CAInvReadFix -Permission 'User.Read.All')
        }
        $targets = @($users | Where-Object { $_.userType -eq 'Member' -and $_.accountEnabled -eq $true })
        if ($targets.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No enabled member accounts were found, so there is nothing to check.' -Evidence @($users | Select-Object -First 500) -Fix 'Nothing to fix: there is no account to judge.'
        }
        $legacy = [System.Collections.Generic.List[object]]::new()
        $unmeasured = [System.Collections.Generic.List[object]]::new()
        $judged = [System.Collections.Generic.List[object]]::new()
        foreach ($user in $targets) {
            try {
                if (-not $user.id) { throw 'User ID is missing.' }
                $id = [uri]::EscapeDataString([string]$user.id)
                $result = @(Read-CAInvGraph "users/$id/authentication/requirements" -ApiVersion beta)
                if ($result.Count -ne 1) { throw 'Authentication requirements did not return exactly one object.' }
                $state = [string](Get-CAInvProperty $result[0] 'perUserMfaState' '')
                if ($state -notin @('disabled', 'enabled', 'enforced')) { throw "Unknown per-user MFA state '$state'." }
                if ($judged.Count -lt 500) { $judged.Add([pscustomobject]@{ Id = $user.id; UserPrincipalName = $user.userPrincipalName; perUserMfaState = $state }) }
                if ($state -in @('enabled', 'enforced')) {
                    $legacy.Add([pscustomobject]@{ Id = $user.id; UserPrincipalName = $user.userPrincipalName; State = $state })
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unmeasured.Add([pscustomobject]@{ Id = $user.id; UserPrincipalName = $user.userPrincipalName; Reason = $_.Exception.Message })
            }
        }
        $link = [ordered]@{ 'Per-user Microsoft Entra multifactor authentication' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates' }
        $uncheckedRows = @($unmeasured | Sort-Object UserPrincipalName | ForEach-Object { [pscustomobject]@{ User = $_.UserPrincipalName; 'Why it could not be checked' = $_.Reason } })
        $evidence = [pscustomobject]@{ enabledMembers = $targets.Count; users = $judged.ToArray(); legacy = $legacy.ToArray(); notChecked = $unmeasured.ToArray() }
        if ($legacy.Count -gt 0) {
            $rows = @($legacy | Sort-Object UserPrincipalName | ForEach-Object {
                [pscustomobject]@{ User = $_.UserPrincipalName; 'Per-user MFA' = if ($_.State -eq 'enforced') { 'Enforced' } else { 'Enabled' } }
            })
            $affected = @($legacy | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
            $skippedText = if ($unmeasured.Count -gt 0) { " $(Format-CAInvCount $unmeasured.Count 'other account') could not be checked." } else { '' }
            $fix = Format-CAInvFix -Goal "turn per-user MFA off for $(Format-CAInvFixName @($rows | ForEach-Object User))." -Steps @(
                'Check first that a policy that is on asks these users for MFA. `MP.CA.Inv.Foundation-09` shows that.'
                'Go to **Entra ID** > **Users** and select **Per-user MFA**.'
                'Select the users in the table and choose **Disable MFA**.'
            ) -WatchOut 'Without a policy that asks for MFA, these users sign in without it. Their registered methods stay.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$($legacy.Count) of $(Format-CAInvCount $targets.Count 'enabled member') $(if ($legacy.Count -eq 1) { 'uses' } else { 'use' }) legacy per-user MFA.$skippedText" -Table $rows -UserTable $uncheckedRows -Expected 'No account uses legacy per-user MFA. Turn it off per user and let Conditional Access enforce MFA.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($unmeasured.Count -gt 0) {
            $affected = @($unmeasured | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
            $fix = Format-CAInvFix -Goal 'let the check read the MFA state of the users in the table.' -Steps @(
                'Look at the reason in the table.'
                'Give the account that runs Maester `Policy.Read.All` and `User.Read.All`, and the role **Global Reader** or **Authentication Policy Administrator**.'
                'Connect again and run the test again.'
            )
            return Complete-CAInvTest -Skipped -Summary "$($unmeasured.Count) of $(Format-CAInvCount $targets.Count 'enabled member') could not be checked, so legacy per-user MFA cannot be ruled out." -Table $uncheckedRows -Expected 'Every enabled member can be checked. Fix the cause shown and run the test again.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "None of the $(Format-CAInvCount $targets.Count 'enabled member') uses legacy per-user MFA." -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Per-user MFA could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'User.Read.All', 'Policy.Read.All') }
}

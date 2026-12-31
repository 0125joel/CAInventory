function Test-MpCAInvFoundation04 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-04',Title='Legacy per-user MFA',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',LongRunning=$true,Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-turn-off-per-user-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvGraph 'users?$select=id,userPrincipalName,userType,accountEnabled')
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'No users were returned, so legacy per-user MFA could not be checked.' -Fix (Get-CAInvReadFix -Permission 'User.Read.All')
        }
        $targets = @($users | Where-Object { $_.accountEnabled -eq $true })
        if ($targets.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No enabled accounts were found, so there is nothing to check.' -Evidence @($users | Select-Object -First 500) -Fix 'Nothing to fix: there is no account to judge.'
        }
        $legacy = [System.Collections.Generic.List[object]]::new()
        $unmeasured = [System.Collections.Generic.List[object]]::new()
        $judged = [System.Collections.Generic.List[object]]::new()
        $removed = 0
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
                # Deleted after the users were read: the others are still judged, and the removal is stated.
                if (Test-CAInvGraphNotFound -ErrorRecord $_) { $removed++; continue }
                if (-not (Test-CAInvReadError $_)) { throw }
                $unmeasured.Add([pscustomobject]@{ Id = $user.id; UserPrincipalName = $user.userPrincipalName; Reason = $_.Exception.Message })
            }
        }
        $present = $targets.Count - $removed
        $removedFact = if ($removed -gt 0) { [ordered]@{ 'Removed during the run' = "$(Format-CAInvCount $removed 'enabled account') $(if ($removed -eq 1) { 'was' } else { 'were' }) deleted while the check ran and left out." } } else { [ordered]@{} }
        if ($present -eq 0) {
            return Complete-CAInvTest -Passed $true -Evidence @($targets | Select-Object -First 500) -Summary "All $(Format-CAInvCount $targets.Count 'enabled account') $(if ($targets.Count -eq 1) { 'was' } else { 'were' }) deleted while the check ran, so no account is left to check for legacy per-user MFA." -Fact $removedFact -Fix 'Nothing to fix: there is no account to judge.'
        }
        $link = [ordered]@{ 'Per-user Microsoft Entra multifactor authentication' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates' }
        $uncheckedRows = @($unmeasured | Sort-Object UserPrincipalName | ForEach-Object { [pscustomobject]@{ User = $_.UserPrincipalName; 'Why it could not be checked' = $_.Reason } })
        $evidence = [pscustomobject]@{ enabledAccounts = $targets.Count; users = $judged.ToArray(); legacy = $legacy.ToArray(); notChecked = $unmeasured.ToArray() }
        if ($legacy.Count -gt 0) {
            $uses = "$($legacy.Count) of $(Format-CAInvCount $present 'enabled account') $(if ($legacy.Count -eq 1) { 'uses' } else { 'use' }) legacy per-user MFA"
            $rows = @($legacy | Sort-Object UserPrincipalName | ForEach-Object {
                [pscustomobject]@{ User = $_.UserPrincipalName; 'Per-user MFA' = if ($_.State -eq 'enforced') { 'Enforced' } else { 'Enabled' } }
            })
            $affected = @($legacy | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
            # Microsoft Learn keeps per-user MFA for a tenant whose licenses do not include Conditional Access.
            $licenses = $null
            try { $licenses = Get-CAInvLicense }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                return Complete-CAInvTest -Investigate -Undecided -KeepOnError -Summary "$uses. The licenses could not be read, so it is not known whether Conditional Access can replace it: $($_.Exception.Message)" -Table $rows -Evidence $evidence -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All')
            }
            if (-not $licenses.EntraIdP1) {
                return Complete-CAInvTest -Skipped -SkipReason 'No Entra ID P1 license' -Summary "$uses, and the tenant has no Entra ID P1 license for Conditional Access. Keep it on, or use security defaults." -Table $rows -Evidence $evidence -Fix 'Nothing to fix: keep per-user MFA until security defaults are on, or until the tenant has Entra ID P1 and your own policies ask for MFA.'
            }
            $skippedText = if ($unmeasured.Count -gt 0) { " $(Format-CAInvCount $unmeasured.Count 'other account') could not be checked." } else { '' }
            $fix = Format-CAInvFix -Goal "turn per-user MFA off for $(Format-CAInvFixName @($rows | ForEach-Object User))." -Steps @(
                'Check first that a policy that is on asks these users for MFA. `MP.CA.Inv.Foundation-09` shows that.'
                'Go to **Entra ID** > **Users** and select **Per-user MFA**.'
                'Select the users in the table and choose **Disable MFA**.'
            ) -WatchOut 'Without a policy that asks for MFA, these users sign in without it. Their registered methods stay.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$uses.$skippedText" -Table $rows -UserTable $uncheckedRows -Fact $removedFact -Expected 'No account uses legacy per-user MFA. Turn it off per user and let Conditional Access enforce MFA.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($unmeasured.Count -gt 0) {
            $affected = @($unmeasured | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
            $fix = Format-CAInvFix -Goal 'let the check read the MFA state of the users in the table.' -Steps @(
                'Look at the reason in the table.'
                'Give the account that runs Maester `Policy.Read.All` and `User.Read.All`, and the role **Global Reader** or **Authentication Policy Administrator**.'
                'Connect again and run the test again.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary "$($unmeasured.Count) of $(Format-CAInvCount $present 'enabled account') could not be checked, so legacy per-user MFA cannot be ruled out." -Fact $removedFact -Table $uncheckedRows -Expected 'Every enabled account can be checked. Fix the cause shown and run the test again.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "None of the $(Format-CAInvCount $present 'enabled account') uses legacy per-user MFA." -Fact $removedFact -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Per-user MFA could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'User.Read.All', 'Policy.Read.All') }
}

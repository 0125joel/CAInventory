function Test-MpCAInvEvidence07 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-07',Title='No user with open high risk',Product='entra',Feature='identity-protection',Area='logging-and-detection',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 was not detected, so risky users are not available.' -Evidence $licenses -Fix (Get-CAInvLicenseFix -License 'Entra ID P2') }
        $users = @(Read-CAInvGraph 'identityProtection/riskyUsers')
        # Zero Trust 21861: a user at high risk whom nobody handled. Learn: a user confirmed compromised is set to high and stays
        # risky until remediated. No norm asks for medium and low to be empty, so those are shown and do not decide.
        # An administrator cannot dismiss the risk of a deleted user (Learn), so that account is shown and does not decide either.
        $rows = @(foreach ($user in $users) {
            $state = [string](Get-CAInvProperty $user 'riskState' '')
            if ($state -in @('none', 'dismissed', 'remediated', 'confirmedSafe')) { continue }
            $level = [string](Get-CAInvProperty $user 'riskLevel' '')
            $kind = if ((Get-CAInvProperty $user 'isDeleted' $false) -eq $true) { 'Deleted' }
            elseif ($state -eq 'confirmedCompromised') { 'High' }
            elseif ($state -eq 'atRisk' -and $level -eq 'high') { 'High' }
            elseif ($state -eq 'atRisk' -and $level -in @('medium', 'low')) { 'Lower' }
            else { 'Unknown' }
            $name = [string](Get-CAInvProperty $user 'userPrincipalName' '')
            $updated = Get-CAInvProperty $user 'riskLastUpdatedDateTime' $null
            $date = [datetimeoffset]::MinValue
            if ($updated -is [datetime]) { $updated = $updated.ToUniversalTime().ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) }
            elseif ([datetimeoffset]::TryParse([string]$updated, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) { $updated = $date.UtcDateTime.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) }
            [pscustomobject]@{
                Kind  = $kind
                Empty = -not $state -or ($state -eq 'atRisk' -and -not $level)
                Order = [array]::IndexOf(@('High', 'Unknown', 'Lower', 'Deleted'), $kind) * 10 + $(if ($level -eq 'low') { 1 } else { 0 })
                User  = $user
                Name  = if ($name) { $name } else { [string]$user.id }
                Row   = [pscustomobject]@{
                    User         = if ($name) { $name } else { [string]$user.id }
                    'Risk level' = if ($level) { $level } else { 'Not returned' }
                    'Risk state' = if ($state) { $state } else { 'Not returned' }
                    'Updated'    = [string]$updated
                    'Counts'     = switch ($kind) { 'High' { 'Yes' } 'Unknown' { 'Not known' } 'Lower' { 'No, medium or low risk' } 'Deleted' { 'No, deleted account' } }
                }
            }
        })
        $rows = @($rows | Sort-Object Order, Name)
        $high = @($rows | Where-Object Kind -eq 'High')
        $unknown = @($rows | Where-Object Kind -eq 'Unknown')
        $lower = @($rows | Where-Object Kind -eq 'Lower')
        $deleted = @($rows | Where-Object Kind -eq 'Deleted')
        $table = @($rows | ForEach-Object { $_.Row })
        # Without userDisplayName: Maester redacts the sign-in name and the id, not that field.
        $raw = @($rows | ForEach-Object { $_.User | Select-Object id, userPrincipalName, isDeleted, isProcessing, riskLevel, riskState, riskDetail, riskLastUpdatedDateTime })
        # Shown in the table, but no reason for the result.
        $facts = [ordered]@{}
        if ($lower.Count -gt 0) { $facts['Medium or low risk'] = "$(Format-CAInvCount $lower.Count 'user') with medium or low risk $(if ($lower.Count -eq 1) { 'is listed and does' } else { 'are listed and do' }) not count." }
        if ($deleted.Count -gt 0) { $facts['Deleted'] = "$(Format-CAInvCount $deleted.Count 'deleted account') $(if ($deleted.Count -eq 1) { 'is listed and does' } else { 'are listed and do' }) not count." }
        $expected = 'No user has open high risk. Each one is investigated, and the risk is then remediated, dismissed or confirmed safe.'
        $link = [ordered]@{
            'Investigate risk' = 'https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-investigate-risk'
            'Remediate risks and unblock users' = 'https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-remediate-unblock'
        }
        if ($high.Count -gt 0) {
            if ($unknown.Count -gt 0) { $facts['Not known'] = "for $(Format-CAInvCount $unknown.Count 'other user') Graph returned no usable risk state or level." }
            $affected = @($high | ForEach-Object { [pscustomobject]@{ id = [string]$_.User.id; displayName = $_.Name } })
            $fix = Format-CAInvFix -Goal "investigate and close the risk of $(Format-CAInvFixName @($high | ForEach-Object Name))." -Steps @(
                'Go to **ID Protection** > **Risky users** and open each user with **Yes** under Counts.'
                'Look at the risk detections and the recent sign-ins, and ask the user whether they recognize them. Do not use email or Teams for that.'
                'Compromised: choose **Confirm user compromised**, then **Reset password**. Revoke the sessions, and check the methods, mailbox rules and app consents.'
                'False alarm: choose **Confirm user safe**.'
                'Real but harmless, such as a planned penetration test: choose **Dismiss user risk**.'
                'To solve most risks without an administrator, use the risk policies of `MP.CA.Inv.Evidence-09`.'
            ) -WatchOut @(
                'Never dismiss a risk only to clear this result.'
                'A password that the user changes in on-premises Active Directory closes the risk only with password hash synchronization and **Allow on-premises password change to reset user risk**. A reset there by an administrator needs more: see [Generate a temporary password](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-remediate-unblock#generate-a-temporary-password).'
                'A user without a password cannot reset one: use a policy with **Require risk remediation**.'
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $high.Count 'user') $(if ($high.Count -eq 1) { 'has' } else { 'have' }) high risk or $(if ($high.Count -eq 1) { 'is' } else { 'are' }) confirmed compromised, and that risk is still open." -Table $table -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        # Returned, but the value is not one that this check knows: a person looks. An empty value was not measured.
        if ($unknown.Count -gt 0 -and @($unknown | Where-Object Empty).Count -eq 0) {
            $values = @($unknown | ForEach-Object { "state '$($_.Row.'Risk state')' with level '$($_.Row.'Risk level')'" } | Select-Object -Unique) -join ', '
            $fix = Format-CAInvFix -Goal 'look at the users with **Not known** under Counts.' -Steps @(
                'Open **ID Protection** > **Risky users** and look at the risk of each of these users.'
                'High risk that nobody handled: investigate it, and then remediate, dismiss or confirm the user safe.'
                'The result stays Investigate until this check knows the value. Look for a newer version of this pack.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $unknown.Count 'risky user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) a risk that this check does not know: $values." -Table $table -Fact $facts -Expected $expected -Evidence $raw -Fix $fix
        }
        if ($unknown.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'get a risk state and level for the users with **Not known** under Counts.' -Steps @(
                'Run the test again later.'
                'Still empty? Open **ID Protection** > **Risky users** and look at each of these users.'
            ) -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Risk state or level not returned' -Summary "For $(Format-CAInvCount $unknown.Count 'risky user') Graph returned no usable risk state or level, so high risk cannot be ruled out." -Table $table -Fact $facts -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "No $(if ($deleted.Count -gt 0) { 'existing ' })user has high risk that is still open." -Table $table -Fact $facts -Evidence $raw -Fix $(if ($lower.Count -gt 0) { 'Nothing to fix. Look at the users with medium or low risk too: a policy for high risk does not reach them.' } else { 'Nothing to fix.' })
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky users could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All', 'IdentityRiskyUser.Read.All') }
}

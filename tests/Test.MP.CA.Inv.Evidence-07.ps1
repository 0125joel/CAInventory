function Test-MpCAInvEvidence07 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-07',Title='No user with open high risk',Product='entra',Feature='identity-protection',Area='logging-and-detection',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 was not detected, so risky users are not available.' }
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
        $note = ''
        if ($lower.Count -gt 0) { $note += " $(Format-CAInvCount $lower.Count 'user') with medium or low risk $(if ($lower.Count -eq 1) { 'is' } else { 'are' }) listed and $(if ($lower.Count -eq 1) { 'does' } else { 'do' }) not count." }
        if ($deleted.Count -gt 0) { $note += " $(Format-CAInvCount $deleted.Count 'deleted account') $(if ($deleted.Count -eq 1) { 'is' } else { 'are' }) listed and $(if ($deleted.Count -eq 1) { 'does' } else { 'do' }) not count." }
        if ($high.Count -gt 0) {
            $unknownNote = if ($unknown.Count -gt 0) { " For $(Format-CAInvCount $unknown.Count 'other user') Graph returned no usable risk state or level." } else { '' }
            $affected = @($high | ForEach-Object { [pscustomobject]@{ id = [string]$_.User.id; displayName = $_.Name } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $high.Count 'user') $(if ($high.Count -eq 1) { 'has' } else { 'have' }) high risk or $(if ($high.Count -eq 1) { 'is' } else { 'are' }) confirmed compromised, and that risk is still open.$unknownNote$note" -Table $table -Expected 'No user has open high risk. Each one is investigated, and the risk is then remediated, dismissed or confirmed safe.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw
        }
        if ($unknown.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Risk state or level not returned' -Summary "For $(Format-CAInvCount $unknown.Count 'risky user') Graph returned no usable risk state or level, so high risk cannot be ruled out.$note" -Table $table -Evidence $raw
        }
        Complete-CAInvTest -Passed $true -Summary "No $(if ($deleted.Count -gt 0) { 'existing ' })user has high risk that is still open.$note" -Table $table -Evidence $raw
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risky users could not be assessed: $($_.Exception.Message)" }
}

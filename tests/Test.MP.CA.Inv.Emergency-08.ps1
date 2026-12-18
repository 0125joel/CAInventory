function Test-MpCAInvEmergency08 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-08',Title='Emergency access without dependency on PIM',Product='entra',Feature='privileged-identity-management',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag='Emergency',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole)
        $ga = @($roles | Where-Object {
            $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator'
        })
        if (@($ga | Where-Object { -not $_.principalType }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary 'Some Global Administrator assignments have no principal type, so it cannot be told which of them are permanent user assignments.'
        }
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        $expected = 'Every configured emergency account has a permanent (not PIM-eligible) Global Administrator assignment, so there is a way in that does not depend on an activation.'
        if ($permanent.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No user has a permanent Global Administrator assignment. If every assignment needs a PIM activation and the activation fails, nobody can reach tenant administration.' -Expected $expected
        }
        $permanentIds = @($permanent | ForEach-Object { [string]$_.principalId } | Select-Object -Unique)
        $emergency = @(Read-CAInvEmergencyAccount)
        if ($emergency.Count -eq 0) {
            $names = Resolve-CAInvName -Id $permanentIds
            $rows = @($permanentIds | ForEach-Object { [pscustomobject]@{ Account = $names[$_]; Role = 'Global Administrator (permanent)' } })
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$(Format-CAInvCount $permanentIds.Count 'user') $(if ($permanentIds.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment. No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." -Table $rows
        }
        $ids = @($emergency | ForEach-Object { $_.id })
        $matched = @($permanent | Where-Object { $_.principalId -in $ids })
        $matchedIds = @($matched | ForEach-Object { [string]$_.principalId } | Select-Object -Unique)
        $rows = @($emergency | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.userPrincipalName; 'Permanent Global Administrator' = ([string]$_.id -in $matchedIds) } })
        $affected = @($emergency | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        if ($matchedIds.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "None of the $(Format-CAInvCount $emergency.Count 'emergency account') has a permanent Global Administrator assignment. The permanent assignments that exist belong to other accounts." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $matched
        }
        $missing = @($emergency | Where-Object { [string]$_.id -notin $matchedIds })
        if ($missing.Count -gt 0) {
            $missingAffected = @($missing | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            return Complete-CAInvTest -Passed $false -Summary "$($missing.Count) of $(Format-CAInvCount $emergency.Count 'emergency account') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no permanent Global Administrator assignment: $(@($missing | ForEach-Object userPrincipalName) -join ', '). $(if ($missing.Count -eq 1) { 'It depends' } else { 'They depend' }) on a PIM activation to reach tenant administration." -Table $rows -Expected $expected -AffectedObjects $missingAffected -AffectedObjectType Users -Evidence $matched
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $emergency.Count 'emergency account') $(if ($emergency.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment, so there is a way in without a PIM activation." -Table $rows -Evidence $matched
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent emergency access could not be assessed: $($_.Exception.Message)" }
}

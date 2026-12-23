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
        $link = [ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' }
        $assign = 'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and select Global Administrator.'
        $untyped = @($ga | Where-Object { -not $_.principalType })
        if ($untyped.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary "$(Format-CAInvCount $untyped.Count 'Global Administrator assignment') $(if ($untyped.Count -eq 1) { 'has' } else { 'have' }) no principal type, so permanent user assignments cannot be told apart." -Evidence ([pscustomobject]@{ GlobalAdminAssignments = $ga }) -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory', 'Directory.Read.All')
        }
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        $expected = 'Every configured emergency account has a permanent (not PIM-eligible) Global Administrator assignment.'
        if ($permanent.Count -eq 0) {
            $fix = Format-CAInvFix -Goal 'give your emergency accounts a permanent Global Administrator assignment.' -Steps @(
                'First set up two emergency accounts (`MP.CA.Inv.Emergency-01`) and name them in `CAInventory.EmergencyAccountUpn`.'
                $assign
                'Is a permanent active assignment not allowed? Change that first under **Settings** of the role.'
                'Give each of them an **Active** assignment that is **Permanently assigned**.'
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No user has a permanent Global Administrator assignment. If a PIM activation fails, nobody can reach tenant administration.' -Fact ([ordered]@{ 'Global Administrator assignments' = "$($ga.Count) found, none of them a permanent active assignment of a user." }) -Expected $expected -Evidence ([pscustomobject]@{ GlobalAdminAssignments = $ga }) -Fix $fix
        }
        $permanentIds = @($permanent | ForEach-Object { [string]$_.principalId } | Select-Object -Unique)
        $emergency = @(Read-CAInvEmergencyAccount)
        if ($emergency.Count -eq 0) {
            $names = Resolve-CAInvName -Id $permanentIds
            $rows = @($permanentIds | ForEach-Object { [pscustomobject]@{ Account = $names[$_]; Role = 'Global Administrator (permanent)' } })
            return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$(Format-CAInvCount $permanentIds.Count 'user') $(if ($permanentIds.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment. No emergency accounts are configured." -Table $rows -Evidence ([pscustomobject]@{ PermanentAssignments = $permanent }) -Fix (Get-CAInvEmergencyNoneFix)
        }
        $ids = @($emergency | ForEach-Object { $_.id })
        $matched = @($permanent | Where-Object { $_.principalId -in $ids })
        $matchedIds = @($matched | ForEach-Object { [string]$_.principalId } | Select-Object -Unique)
        $rows = @($emergency | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.userPrincipalName; 'Permanent Global Administrator' = ([string]$_.id -in $matchedIds) } })
        $raw = [pscustomobject]@{ Accounts = $emergency; PermanentAssignments = $permanent }
        $missing = @($emergency | Where-Object { [string]$_.id -notin $matchedIds })
        if ($missing.Count -gt 0) {
            $missingNames = @($missing | ForEach-Object userPrincipalName)
            $missingAffected = @($missing | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            $fix = Format-CAInvFix -Goal "give $(Format-CAInvFixName $missingNames) a permanent Global Administrator assignment." -Steps @(
                $assign
                'Is a permanent active assignment not allowed? Change that first under **Settings** of the role.'
                "Give $(Format-CAInvFixName $missingNames) an **Active** assignment that is **Permanently assigned**."
                'Then remove the eligible assignment, if there is one.'
            ) -Link $link
            $summary = if ($matchedIds.Count -eq 0) { "$(if ($emergency.Count -eq 1) { 'The only configured emergency account does not have' } else { "None of the $($emergency.Count) emergency accounts has" }) a permanent Global Administrator assignment. The permanent assignments belong to other accounts." }
                else { "$($missing.Count) of $(Format-CAInvCount $emergency.Count 'emergency account') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no permanent Global Administrator assignment and $(if ($missing.Count -eq 1) { 'depends' } else { 'depend' }) on PIM activation." }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects $missingAffected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $emergency.Count 'emergency account') $(if ($emergency.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment." -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent emergency access could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'RoleManagement.Read.Directory') }
}

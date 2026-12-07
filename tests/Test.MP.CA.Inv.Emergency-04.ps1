function Test-MpCAInvEmergency04 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-04',Title='Break-glass and registration campaign',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Emergency',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' }
        $policies = @(Read-CAInvGraph -Uri 'policies/authenticationMethodsPolicy')
        if ($policies.Count -ne 1) { throw 'Authentication methods policy was not returned.' }
        $campaign = Get-CAInvProperty -InputObject $policies[0] -Path 'registrationEnforcement.authenticationMethodsRegistrationCampaign' -Default $null
        if (-not $campaign) { throw 'Registration campaign configuration absent from the policy response.' }
        $state = [string](Get-CAInvProperty -InputObject $campaign -Path 'state' -Default '')
        if ($state -eq 'disabled') { return Complete-CAInvTest -Passed $true -Summary 'The registration campaign is off, so it cannot ask the emergency accounts to register a method.' -Evidence $campaign }
        if ($state -notin @('enabled','default')) { throw "Unknown registration campaign state: $state." }
        $include = @(Get-CAInvProperty -InputObject $campaign -Path 'includeTargets' -Default @())
        $exclude = @(Get-CAInvProperty -InputObject $campaign -Path 'excludeTargets' -Default @())
        $includeGroups = @($include | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' } | ForEach-Object id)
        $excludeGroups = @($exclude | Where-Object targetType -eq group | ForEach-Object id)
        $direct = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups) -Direct
        $transitive = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups)
        $evidence = @(foreach ($account in $accounts) {
            $included = $state -eq 'default' -or 'all_users' -in @($include.id) -or
                $account.id -in @($include | Where-Object targetType -eq user | ForEach-Object id)
            $nestedInclude = $false
            foreach ($id in $includeGroups) {
                if ($account.id -in $direct[$id]) { $included = $true }
                elseif ($account.id -in $transitive[$id]) { $nestedInclude = $true }
            }
            $excludedDirect = $account.id -in @($exclude | Where-Object targetType -eq user | ForEach-Object id)
            $excludedNested = $false
            foreach ($id in $excludeGroups) {
                if ($account.id -in $direct[$id]) { $excludedDirect = $true }
                elseif ($account.id -in $transitive[$id]) { $excludedNested = $true }
            }
            [pscustomobject]@{
                User=$account.userPrincipalName; Included=$included; NestedIncludeOnly=($nestedInclude -and -not $included)
                DirectlyExcluded=$excludedDirect; NestedExclusionOnly=($excludedNested -and -not $excludedDirect)
                Review=((-not $excludedDirect) -and ($included -or $nestedInclude))
            }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{
                User = $_.User
                'Targeted by the campaign' = [bool]($_.Included -or $_.NestedIncludeOnly)
                Excluded = if ($_.DirectlyExcluded) { 'Yes, directly' } elseif ($_.NestedExclusionOnly) { 'Only through a nested group' } else { 'No' }
            }
        })
        $affected = @($accounts | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $review = @($evidence | Where-Object Review -eq $true)
        if ($review.Count -gt 0) {
            $campaignScope = if ($state -eq 'default') { ' The campaign is Microsoft-managed, so Microsoft decides whom it targets; this check treats every user as in scope.' } else { '' }
            return Complete-CAInvTest -Investigate -Summary "$($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') can be asked by the registration campaign to register a method, because $(if ($review.Count -eq 1) { 'it is' } else { 'they are' }) targeted and not directly excluded.$campaignScope" -Table $rows -Expected 'The registration campaign is off, or every emergency account is excluded from it directly (as a user or through a group the campaign excludes).' -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account is directly excluded from the registration campaign or not targeted by it." -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency campaign targeting incomplete: $($_.Exception.Message)" }
}

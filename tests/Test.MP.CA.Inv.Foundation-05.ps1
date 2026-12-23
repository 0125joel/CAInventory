function Test-MpCAInvFoundation05 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-05',Title='Every group used in a CA policy exists',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $active = @(Read-CAInvGraph -Uri 'groups?$select=id' -ApiVersion v1.0)
        $activeIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($group in $active) {
            if ($null -ne $group -and $null -ne $group.id) { [void]$activeIds.Add([string]$group.id) }
        }
        $references = @(foreach ($policy in $policies) {
            $ids = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @())
            foreach ($id in @($ids | Where-Object { $_ } | Select-Object -Unique)) {
                [pscustomobject]@{ Policy=$policy.displayName; GroupId=$id }
            }
        })
        $missing = @($references | Where-Object { -not $activeIds.Contains([string]$_.GroupId) })
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $references.Count 'group reference') in your Conditional Access policies point to a group that exists." -Evidence $references
        }
        $deletedIds = $null
        $deletedRead = $false
        $deletedError = $null
        # A group that could not be read never hides one that is proven to be gone.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($reference in $missing) {
            try {
                $resolved = @(Read-CAInvGraph -Uri "groups/$($reference.GroupId)?`$select=id" -ApiVersion v1.0)
                if ($resolved.Count -gt 0) { continue }
            }
            catch {
                $code = Get-CAInvProperty -InputObject $_ -Path 'Exception.Response.StatusCode' -Default $null
                if ([string]$code -notin @('404','NotFound')) {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                    continue
                }
            }
            if (-not $deletedRead) {
                # One read serves every group. If it fails, say so once and keep the groups that are proven gone.
                $deletedRead = $true
                try {
                    # A complete deleted-group read distinguishes a retained object from a stale reference.
                    $deleted = @(Read-CAInvGraph -Uri 'directory/deletedItems/microsoft.graph.group?$select=id' -ApiVersion v1.0)
                    $deletedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    foreach ($item in $deleted) {
                        if ($null -ne $item -and $null -ne $item.id) { [void]$deletedIds.Add([string]$item.id) }
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $deletedError = $_.Exception.Message
                }
            }
            [pscustomobject]@{ Policy=$reference.Policy; GroupId=$reference.GroupId; SoftDeleted=$(if ($null -ne $deletedIds) { $deletedIds.Contains([string]$reference.GroupId) } else { $null }) }
        })
        if ($evidence.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $references.Count 'group reference') in your Conditional Access policies point to a group that exists." -Evidence $references
        }
        # A deleted group keeps its name in the recycle bin for 30 days; after that only the id is left.
        $names = Resolve-CAInvName -Id @($evidence | ForEach-Object { [string]$_.GroupId }) -Max 50
        $rows = @($evidence | Sort-Object Policy | ForEach-Object {
            [pscustomobject]@{
                Policy = $_.Policy
                Group  = ([string]$names[[string]$_.GroupId]) -replace ' \(deleted\)$', ''
                Status = if ($null -eq $_.SoftDeleted) { 'Deleted; not known whether it can be restored' } elseif ($_.SoftDeleted) { 'Deleted, can still be restored' } else { 'Gone for good' }
            }
        })
        $policyCount = @($evidence | ForEach-Object { $_.Policy } | Select-Object -Unique).Count
        $groupCount = @($evidence | ForEach-Object { [string]$_.GroupId } | Select-Object -Unique).Count
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $policyCount 'policy' 'policies') still $(if ($policyCount -eq 1) { 'refers' } else { 'refer' }) to $(Format-CAInvCount $groupCount 'group') that no longer $(if ($groupCount -eq 1) { 'exists' } else { 'exist' }). A deleted group includes or excludes nobody, so the policy does not reach the people you intended.$(if ($deletedError) { " The recycle bin could not be read: $deletedError" })$(Format-CAInvUnreadNote -Reasons $unread -Singular 'group reference')" -Table $rows -Expected 'Every group a policy includes or excludes exists. Restore the group or remove the reference.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Could not authoritatively resolve CA group references: $($_.Exception.Message)" }
}

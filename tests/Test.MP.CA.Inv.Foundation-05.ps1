function Test-MpCAInvFoundation05 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-05',Title='CA references a non-existent group',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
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
            return Complete-CAInvTest -Passed $true -Summary "All $($references.Count) CA group references resolve against the fully paged active group inventory." -Evidence $references
        }
        $deletedIds = $null
        $evidence = @(foreach ($reference in $missing) {
            try {
                $resolved = @(Read-CAInvGraph -Uri "groups/$($reference.GroupId)?`$select=id" -ApiVersion v1.0)
                if ($resolved.Count -gt 0) { continue }
            }
            catch {
                $code = Get-CAInvProperty -InputObject $_ -Path 'Exception.Response.StatusCode' -Default $null
                if ([string]$code -notin @('404','NotFound')) { throw }
            }
            if ($null -eq $deletedIds) {
                # A complete deleted-group read distinguishes a retained object from a stale reference.
                $deleted = @(Read-CAInvGraph -Uri 'directory/deletedItems/microsoft.graph.group?$select=id' -ApiVersion v1.0)
                $deletedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($item in $deleted) {
                    if ($null -ne $item -and $null -ne $item.id) { [void]$deletedIds.Add([string]$item.id) }
                }
            }
            [pscustomobject]@{ Policy=$reference.Policy; GroupId=$reference.GroupId; SoftDeleted=$deletedIds.Contains([string]$reference.GroupId) }
        })
        Complete-CAInvTest -Passed ($evidence.Count -eq 0) -Summary "$($evidence.Count) CA references point to deleted or missing groups; all policy states are included." -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Could not authoritatively resolve CA group references: $($_.Exception.Message)" }
}

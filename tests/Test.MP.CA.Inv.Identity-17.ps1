function Test-MpCAInvIdentity17 {
    [MaesterTest(Id='MP.CA.Inv.Identity-17',Title='Workload identity population',Product='entra',Feature='applications',Area='applications',ResourceType='ServicePrincipal',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Application.Read.All', 'Organization.Read.All'
    try {
        $principals = @(Read-CAInvGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        if ($principals.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No service principals returned' -Summary 'No service principals were returned, so the number of workload identities is not known.' -Fix (Get-CAInvReadFix -Permission $permission) }
        $managed = @($principals | Where-Object { $_.servicePrincipalType -eq 'ManagedIdentity' })
        $applications = @($principals | Where-Object { $_.servicePrincipalType -eq 'Application' })
        # Conditional Access for workload identities covers only service principals of apps registered in this tenant
        # (single-tenant); Microsoft, third-party and multitenant apps and managed identities are out of scope.
        $tenantId = [string](@(Read-CAInvGraph -Uri 'organization?$select=id')[0].id)
        $own = @($applications | Where-Object { $tenantId -and [string]$_.appOwnerOrganizationId -eq $tenantId })
        $rows = @(
            [pscustomobject]@{ Type = 'Apps registered in this tenant'; Count = $own.Count; 'Conditional Access for workload identities' = 'Can be targeted when the app is single-tenant (Workload ID Premium)' }
            [pscustomobject]@{ Type = 'Microsoft, third-party and other tenants'' apps'; Count = $applications.Count - $own.Count; 'Conditional Access for workload identities' = 'Not covered' }
            [pscustomobject]@{ Type = 'Managed identities'; Count = $managed.Count; 'Conditional Access for workload identities' = 'Not covered; use access reviews' }
            [pscustomobject]@{ Type = 'Other'; Count = ($principals.Count - $managed.Count - $applications.Count); 'Conditional Access for workload identities' = 'Not covered' }
        )
        # The list of every service principal can be thousands of lines, so the raw data holds the counts and the apps that can be targeted.
        $evidence = [pscustomobject]@{ counts = $rows; appsRegisteredInThisTenant = @($own | Sort-Object displayName | Select-Object -First 200); appsInThisTenantNotShown = [math]::Max(0, $own.Count - 200) }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $principals.Count 'service principal'). Conditional Access for workload identities can target only the $(Format-CAInvCount $own.Count 'app') registered in this tenant." -Table $rows -Evidence $evidence -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Identity-18` shows which workload identities are at risk.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Workload identities could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}

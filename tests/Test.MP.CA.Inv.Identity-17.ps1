function Test-MpCAInvIdentity17 {
    [MaesterTest(Id='MP.CA.Inv.Identity-17',Title='Workload identity population',Product='entra',Feature='applications',Area='applications',ResourceType='ServicePrincipal',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CAInvGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        if ($principals.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No service principals returned' -Summary 'No service principals were returned, so the number of workload identities is not known.' }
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
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $principals.Count 'service principal'). Only the $(Format-CAInvCount $own.Count 'app') registered in this tenant can be targeted by Conditional Access for workload identities; the $(Format-CAInvCount $managed.Count 'managed identity' 'managed identities') and other apps cannot." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Workload identities could not be read: $($_.Exception.Message)" }
}

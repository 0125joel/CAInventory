function Test-MpCAInvCondition11 {
    [MaesterTest(Id='MP.CA.Inv.Condition-11',Title='Legacy authentication drilldown (user/app/device type)',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',LongRunning=$true,Tag='Condition',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No Graph sign-in evidence is available to establish whether a drilldown applies.' }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No successful known legacy-client sign-ins were observed in Graph; absence of usage is not proven.' }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $clients = @((Get-CAInvLegacyClientApp) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }) -join ','
        $query = @"
let legacyClients = dynamic([$clients]);
union
  (SigninLogs | where TimeGenerated >= ago(${days}d) | where ResultType == "0" | where ClientAppUsed in~ (legacyClients)
   | project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceDetail = todynamic(DeviceDetail)),
  (AADNonInteractiveUserSignInLogs | where TimeGenerated >= ago(${days}d) | where ResultType == "0" | where ClientAppUsed in~ (legacyClients)
   | project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceDetail = todynamic(DeviceDetail))
| extend DeviceOS = tostring(DeviceDetail.operatingSystem)
| summarize Count = count(), LastSeen = max(TimeGenerated) by UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceOS
| top 200 by Count desc
"@
        $rows = @(Read-CAInvLogAnalytics -Query $query)
        if ($rows.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'Graph observed successful legacy sign-ins, but the workspace drilldown returned no rows. Collection and retention are not established.'
        }
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($rows.Count) user/app/client/device combinations, limited to the top 200 in the requested $days-day window. This does not establish complete log collection or retention." -Evidence $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication drilldown could not be collected: $($_.Exception.Message)" }
}

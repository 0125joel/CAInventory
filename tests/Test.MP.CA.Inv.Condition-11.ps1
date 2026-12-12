function Test-MpCAInvCondition11 {
    [MaesterTest(Id='MP.CA.Inv.Condition-11',Title='Legacy authentication drilldown (user/app/device type)',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',Tag='Condition',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No sign-ins were returned, so there is no legacy use to break down.' }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No successful legacy sign-ins were found, so there is nothing to break down.' }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $clients = @((Get-CAInvLegacyClientApp) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }) -join ','
        # Log Analytics can ingest the same sign-in twice (same Id, minutes apart), so each Id is counted once.
        $query = @"
let legacyClients = dynamic([$clients]);
union
  (SigninLogs | where TimeGenerated >= ago(${days}d) | where ResultType == "0" | where ClientAppUsed in~ (legacyClients)
   | project Id, TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceDetail = todynamic(DeviceDetail)),
  (AADNonInteractiveUserSignInLogs | where TimeGenerated >= ago(${days}d) | where ResultType == "0" | where ClientAppUsed in~ (legacyClients)
   | project Id, TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceDetail = todynamic(DeviceDetail))
| summarize arg_max(TimeGenerated, *) by Id
| extend DeviceOS = tostring(DeviceDetail.operatingSystem)
| summarize Count = count(), LastSeen = max(TimeGenerated) by UserPrincipalName, AppDisplayName, ClientAppUsed, DeviceOS
| top 200 by Count desc
"@
        $rows = @(Read-CAInvLogAnalytics -Query $query)
        if ($rows.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary "Graph shows successful legacy sign-ins, but the Log Analytics workspace returned nothing for the last $days days." -Expected 'The workspace holds the Entra sign-in logs for the lookback window, so the drilldown can name who uses legacy authentication.'
        }
        $userCount = @($rows | ForEach-Object { [string]$_.UserPrincipalName } | Where-Object { $_ } | Select-Object -Unique).Count
        $appCount = @($rows | ForEach-Object { [string]$_.AppDisplayName } | Where-Object { $_ } | Select-Object -Unique).Count
        $table = @($rows | ForEach-Object {
            [pscustomobject]@{
                User = [string]$_.UserPrincipalName; App = [string]$_.AppDisplayName; 'Client app' = [string]$_.ClientAppUsed
                'Device OS' = [string]$_.DeviceOS; 'Sign-ins' = $_.Count; 'Last seen' = [string]$_.LastSeen
            }
        })
        Complete-CAInvTest -Passed $true -Summary "In the last $days days $(Format-CAInvCount $userCount 'user') signed in with legacy authentication through $(Format-CAInvCount $appCount 'app'). These are the ones to migrate before you block it." -Table $table -Evidence $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication drilldown could not be collected: $($_.Exception.Message)" }
}

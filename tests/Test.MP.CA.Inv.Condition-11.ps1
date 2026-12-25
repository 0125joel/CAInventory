function Test-MpCAInvCondition11 {
    [MaesterTest(Id='MP.CA.Inv.Condition-11',Title='Legacy authentication drilldown (user/app/device type)',Product='entra',Feature='monitoring',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',Tag='Condition',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Read from Graph like Condition-09, not from Log Analytics: the same rows, the same settings and the same reads.
        $history = Read-CAInvSignInHistory
        $signins = @($history.Rows)
        if ($signins.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No sign-ins were returned, so there is no legacy use to break down.' -Fact (Add-CAInvNotReadFact -History $history) -Fix 'Nothing to fix: there is nothing to list. If you expect sign-ins, give the account that runs Maester `AuditLog.Read.All`; the sign-in logs need Microsoft Entra ID P1.' }
        $impactDays = [int](Get-MtSetting -Name 'CAInventory.ImpactLookbackDays' -Default 14)
        if ($impactDays -lt 1 -or $impactDays -gt 30) { throw 'CAInventory.ImpactLookbackDays must be a whole number of days between 1 and 30.' }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        # The non-interactive log adds the token refreshes of legacy clients (Condition-09 reads it the same way).
        $nonInteractive = @()
        $nonInteractiveError = $null
        $nonInteractiveEmpty = $false
        try {
            $read = Read-CAInvLegacyNonInteractiveSignIn -Days $impactDays
            $nonInteractive = @($read.Rows)
            $nonInteractiveEmpty = -not $read.HasData
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $nonInteractiveError = $_.Exception.Message
        }
        $legacyNon = @(Get-CAInvSuccessfulLegacySignIn -SignIn $nonInteractive)
        if ($legacy.Count -eq 0 -and $legacyNon.Count -eq 0) {
            $counts = @([pscustomobject]@{ interactivePeriod = $history.Period; interactiveSignIns = (Measure-CAInvSignIn $signins); nonInteractiveDays = $impactDays; nonInteractiveLegacySignIns = (Measure-CAInvSignIn $nonInteractive); successfulLegacySignIns = 0 })
            if ($nonInteractiveError) {
                return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary "The interactive log of $($history.Period) holds no successful legacy sign-in. The non-interactive sign-ins could not be read." -Fact (Add-CAInvNotReadFact -History $history -Fact ([ordered]@{ 'Read error' = $nonInteractiveError })) -Evidence $counts -Fix (Get-CAInvLegacyFix -Permission 'AuditLog.Read.All')
            }
            if ($nonInteractiveEmpty) {
                return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "The interactive log of $($history.Period) holds no successful legacy sign-in. The non-interactive log returned no sign-ins for $impactDays days." -Fact (Add-CAInvNotReadFact -History $history) -Evidence $counts -Fix "Nothing to fix: there is nothing to list. Check that the non-interactive sign-in log in Entra ID holds sign-ins of the last $impactDays days."
            }
            return Complete-CAInvTest -Skipped -Summary 'No successful legacy sign-ins were found, so there is nothing to break down.' -Fact (Add-CAInvNotReadFact -History $history) -Evidence $counts -Fix 'Nothing to fix: there is no legacy use to list.'
        }

        # One group per user, app, client app, operating system and log, with the sign-ins of the group counted.
        $groups = @{}
        $items = @(
            @($legacy | ForEach-Object { [pscustomobject]@{ Log = 'Interactive'; Event = $_ } }) +
            @($legacyNon | ForEach-Object { [pscustomobject]@{ Log = 'Non-interactive'; Event = $_ } })
        )
        foreach ($item in $items) {
            $event = $item.Event
            $user = [string](Get-CAInvProperty $event 'userPrincipalName' '')
            $app = [string](Get-CAInvProperty $event 'appDisplayName' '')
            $client = ([string](Get-CAInvProperty $event 'clientAppUsed' '')).Trim()
            $os = [string](Get-CAInvProperty $event 'deviceDetail.operatingSystem' '')
            $key = @($item.Log, $user, $app, $client, $os) -join [char]0x1F
            if (-not $groups.ContainsKey($key)) {
                $groups[$key] = [pscustomobject]@{ Log = $item.Log; User = $user; App = $app; Client = $client; OS = $os; Signins = 0; Last = $null }
            }
            $group = $groups[$key]
            $group.Signins += Measure-CAInvSignIn @($event)
            $created = ConvertTo-CAInvUtcDate (Get-CAInvProperty $event 'createdDateTime')
            if ($null -ne $created -and ($null -eq $group.Last -or $created -gt $group.Last)) { $group.Last = $created }
        }
        $sorted = @($groups.Values | Sort-Object -Property Signins -Descending)
        # The users and apps are counted over every group; the table shows the first 200 groups only.
        $userCount = @($sorted | ForEach-Object { $_.User } | Where-Object { $_ } | Select-Object -Unique).Count
        $appCount = @($sorted | ForEach-Object { $_.App } | Where-Object { $_ } | Select-Object -Unique).Count
        $shown = @($sorted | Select-Object -First 200)
        $table = @($shown | ForEach-Object {
            [pscustomobject]@{
                User = $_.User; App = $_.App; 'Client app' = $_.Client; 'Device OS' = $_.OS; Log = $_.Log
                'Sign-ins' = $_.Signins
                'Last seen' = $(if ($null -ne $_.Last) { $_.Last.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { '' })
            }
        })
        $facts = [ordered]@{}
        if ($nonInteractiveError) { $facts['Not included'] = "The non-interactive sign-ins, which could not be read: $nonInteractiveError" }
        elseif ($nonInteractiveEmpty) { $facts['Not included'] = "The non-interactive log returned no sign-ins for the last $impactDays days." }
        if ($sorted.Count -gt 200) { $facts['Shown'] = "The first 200 of $(Format-CAInvCount $sorted.Count 'group' 'groups')." }
        $summary = "$(Format-CAInvCount $userCount 'user') signed in with legacy authentication through $(Format-CAInvCount $appCount 'app') (interactive log: $($history.Period); non-interactive log: last $impactDays days)."
        Complete-CAInvTest -Skipped -SkipReason 'Breakdown only, verdict in Condition-09.' -Summary $summary -Table $table -Fact (Add-CAInvNotReadFact -History $history -Fact $facts) -Evidence $sorted -Fix 'Migrate these users first, starting with the most sign-ins (`MP.CA.Inv.Condition-09`). Then block legacy authentication (`MP.CA.Inv.Condition-10`).'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication drilldown could not be collected: $($_.Exception.Message)" -Fix (Get-CAInvLegacyFix -Message $_.Exception.Message -Permission 'AuditLog.Read.All') }
}

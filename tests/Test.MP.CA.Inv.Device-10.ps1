function Test-MpCAInvDevice10 {
    [MaesterTest(Id='MP.CA.Inv.Device-10',Title='Defender connector',Product='intune',Feature='tenant-administration',Area='devices',ResourceType='Connector',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementConfiguration.Read.All'
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        # Beta: v1.0 has no macEnabled and no partnerDisplayName.
        $connectors = @(Read-CAInvGraph 'deviceManagement/mobileThreatDefenseConnectors' -ApiVersion beta)
        $number = 0
        $described = @(foreach ($connector in $connectors) {
            $number++
            $state = [string](Get-CAInvProperty $connector 'partnerState' '')
            $name = [string](Get-CAInvProperty $connector 'partnerDisplayName' '')
            if (-not $name) { $name = if ($connector.id -eq 'fc780465-2017-40d4-a0c5-307022471b92') { 'Microsoft Defender for Endpoint' } else { "Mobile threat defense connector $number" } }
            $beat = try { $value = [datetime](Get-CAInvProperty $connector 'lastHeartbeatDateTime' $null); if ($value.Year -le 1) { 'never' } else { $value.ToString('yyyy-MM-dd') } } catch { 'not reported' }
            [pscustomobject]@{
                Name = $name; State = $state; Heartbeat = $beat; Connector = $connector
                StateText = switch ($state) { 'notSetUp' { 'Not set up' } 'enabled' { 'Enabled' } 'available' { 'Available, no platform on' } 'unavailable' { 'Unavailable' } 'unresponsive' { 'Unresponsive' } 'error' { 'Error' } 'neverConfigured' { 'Never configured' } default { $state } }
            }
        })
        # Intune uses partner data for compliance per platform: androidEnabled, iosEnabled, windowsEnabled, macEnabled.
        function Get-Device10Platform($Policy) {
            $type = [string](Get-CAInvProperty $Policy '@odata.type' '')
            if ($type -match 'android|aosp') { return 'Android' }
            if ($type -match 'ios') { return 'iOS' }
            if ($type -match 'windows') { return 'Windows' }
            if ($type -match 'macos') { return 'macOS' }
            return 'Other'
        }
        function Test-Device10Covers($Item, $Platform) {
            if ($Item.State -ne 'enabled') { return $false }
            switch ($Platform) {
                'Android' { return [bool](Get-CAInvProperty $Item.Connector 'androidEnabled' $false) }
                'iOS' { return [bool](Get-CAInvProperty $Item.Connector 'iosEnabled' $false) }
                'Windows' { return [bool](Get-CAInvProperty $Item.Connector 'windowsEnabled' $false) }
                'macOS' { return [bool](Get-CAInvProperty $Item.Connector 'macEnabled' $false) }
                default { return $false }
            }
        }
        # Beta: in v1.0 a Windows compliance policy does not return deviceThreatProtectionEnabled.
        # Only an assigned policy is evaluated on devices, so an unassigned one creates no gap.
        $policies = @(Read-CAInvGraph 'deviceManagement/deviceCompliancePolicies?$expand=assignments' -ApiVersion beta)
        $requiring = @($policies | Where-Object { Get-CAInvProperty $_ 'deviceThreatProtectionEnabled' $false })
        $usesThreatProtection = @($requiring | Where-Object { @(Get-CAInvProperty $_ 'assignments' @()).Count -gt 0 })
        $unassigned = @($requiring | Where-Object { @(Get-CAInvProperty $_ 'assignments' @()).Count -eq 0 })
        $facts = [ordered]@{}
        if ($unassigned.Count -gt 0) { $facts['Not counted'] = "$(@($unassigned | ForEach-Object { [string]$_.displayName }) -join ', '): $(if ($unassigned.Count -eq 1) { 'requires' } else { 'require' }) a threat level but $(if ($unassigned.Count -eq 1) { 'is' } else { 'are' }) not assigned." }
        if ($described.Count -eq 0) { $facts['Connectors'] = 'None.' }
        $evidence = @($connectors | ForEach-Object { [pscustomobject]@{
            id = $_.id; partnerDisplayName = Get-CAInvProperty $_ 'partnerDisplayName'; partnerState = $_.partnerState; lastHeartbeatDateTime = Get-CAInvProperty $_ 'lastHeartbeatDateTime'
            androidEnabled = Get-CAInvProperty $_ 'androidEnabled'; iosEnabled = Get-CAInvProperty $_ 'iosEnabled'; windowsEnabled = Get-CAInvProperty $_ 'windowsEnabled'; macEnabled = Get-CAInvProperty $_ 'macEnabled'
            partnerUnresponsivenessThresholdInDays = Get-CAInvProperty $_ 'partnerUnresponsivenessThresholdInDays'
        } })
        $connectorRows = @($described | ForEach-Object { [pscustomobject]@{ Connector = $_.Name; State = $_.StateText; 'Last heartbeat' = $_.Heartbeat } })

        $raw = @([pscustomobject]@{ connectors = @($evidence); compliancePolicies = @($requiring) })

        if ($usesThreatProtection.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No policy requires a threat level' -Summary 'No assigned compliance policy requires a device threat level, so no mobile threat defense connector is tested here.' -Table $connectorRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: no assigned compliance policy requires a device threat level.' }

        $rows = @(foreach ($policy in $usesThreatProtection) {
            $platform = Get-Device10Platform $policy
            $covering = @($described | Where-Object { Test-Device10Covers $_ $platform })
            [pscustomobject]@{
                'Compliance policy' = [string]$policy.displayName
                Platform = $platform
                'Threat data from' = $(if ($covering.Count -gt 0) { ($covering.Name -join ', ') } else { 'No enabled connector for this platform' })
                Covered = ($covering.Count -gt 0)
            }
        })
        $gaps = @($rows | Where-Object { -not $_.Covered })
        $table = @($rows | ForEach-Object { [pscustomobject]@{ 'Compliance policy' = $_.'Compliance policy'; Platform = $_.Platform; 'Threat data from' = $_.'Threat data from' } })
        if ($gaps.Count -gt 0) {
            $list = @($gaps.Platform | Select-Object -Unique)
            $platforms = if ($list.Count -gt 1) { ($list[0..($list.Count - 2)] -join ', ') + ' and ' + $list[-1] } else { $list[0] }
            $facts['Effect'] = 'The threat level is not enforced, or devices cannot become compliant when the connector requires partner data.'
            $names = @($gaps | ForEach-Object 'Compliance policy')
            $known = @($list | Where-Object { $_ -ne 'Other' })
            $steps = @(
                if ($known.Count -gt 0) {
                    'In the Microsoft Intune admin center, go to **Tenant administration** > **Connectors and tokens** > **Mobile Threat Defense**.'
                    'Add the connector, or open it. For Microsoft Defender for Endpoint, also turn on the connection with Intune in the Defender portal.'
                    "Turn on the connection for $($known -join ', ')."
                    'Check that the status is **Enabled** and has a recent synchronization.'
                }
                "Do you not use threat levels$(if ($known.Count -lt $list.Count) { ', or is the platform not supported' })? Remove the threat level from $(Format-CAInvFixName $names)."
            )
            $fix = Format-CAInvFix -Goal $(if ($known.Count -eq 0) { 'remove the threat level that no connector can supply.' } else { "send threat data to the compliance policies for $platforms." }) -Steps $steps -Link ([ordered]@{ 'Enable the Mobile Threat Defense connector' = 'https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'compliance policy' 'compliance policies') $(if ($gaps.Count -eq 1) { 'requires' } else { 'require' }) a device threat level on $platforms, but no enabled connector sends threat data for that platform." -Table $table -UserTable $connectorRows -Fact $facts -Expected 'For every platform whose assigned compliance policy requires a device threat level, a mobile threat defense connector is Enabled with that platform turned on, and it keeps sending heartbeats.' -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Every assigned compliance policy that requires a device threat level gets threat data from an enabled connector for its platform.' -Table $table -UserTable $connectorRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Mobile threat defense connectors could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}

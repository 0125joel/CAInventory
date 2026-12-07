function Test-MpCAInvDevice10 {
    [MaesterTest(Id='MP.CA.Inv.Device-10',Title='Defender connector',Product='intune',Feature='tenant-administration',Area='devices',ResourceType='Connector',Severity='Low',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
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
        $unassignedNote = if ($unassigned.Count -gt 0) { " $(Format-CAInvCount $unassigned.Count 'compliance policy' 'compliance policies') $(if ($unassigned.Count -eq 1) { 'requires' } else { 'require' }) a threat level but $(if ($unassigned.Count -eq 1) { 'is' } else { 'are' }) not assigned, so $(if ($unassigned.Count -eq 1) { 'it is' } else { 'they are' }) not counted: $(@($unassigned | ForEach-Object { [string]$_.displayName }) -join ', ')." } else { '' }
        $connectorText = if ($described.Count -gt 0) { (@($described | ForEach-Object { "$($_.Name): $($_.StateText), last heartbeat $($_.Heartbeat)" }) -join '; ') } else { 'None' }
        $evidence = @($connectors | ForEach-Object { [pscustomobject]@{
            id = $_.id; partnerDisplayName = Get-CAInvProperty $_ 'partnerDisplayName'; partnerState = $_.partnerState; lastHeartbeatDateTime = Get-CAInvProperty $_ 'lastHeartbeatDateTime'
            androidEnabled = Get-CAInvProperty $_ 'androidEnabled'; iosEnabled = Get-CAInvProperty $_ 'iosEnabled'; windowsEnabled = Get-CAInvProperty $_ 'windowsEnabled'; macEnabled = Get-CAInvProperty $_ 'macEnabled'
            partnerUnresponsivenessThresholdInDays = Get-CAInvProperty $_ 'partnerUnresponsivenessThresholdInDays'
        } })
        $connectorRows = @($described | ForEach-Object { [pscustomobject]@{ Connector = $_.Name; State = $_.StateText; 'Last heartbeat' = $_.Heartbeat } })

        if ($usesThreatProtection.Count -eq 0) {
            $enabled = @($described | Where-Object State -eq 'enabled')
            if ($enabled.Count -gt 0) {
                return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $enabled.Count 'mobile threat defense connector') $(if ($enabled.Count -eq 1) { 'is' } else { 'are' }) enabled. No assigned compliance policy requires a device threat level yet.$unassignedNote" -Table $connectorRows -Evidence $evidence
            }
            return Complete-CAInvTest -Skipped -Summary "No assigned compliance policy requires a device threat level, so no mobile threat defense connector is needed.$unassignedNote$(if ($described.Count -gt 0) { " $(Format-CAInvCount $described.Count 'connector') $(if ($described.Count -eq 1) { 'exists' } else { 'exist' }), but none is enabled." })" -Table $connectorRows -Evidence $evidence
        }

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
        $table = @($rows | ForEach-Object { [pscustomobject]@{ 'Compliance policy' = $_.'Compliance policy'; Platform = $_.Platform; 'Threat data from' = $_.'Threat data from' } }) +
            @([pscustomobject]@{ 'Compliance policy' = 'Connectors in this tenant'; Platform = ''; 'Threat data from' = $connectorText })
        if ($gaps.Count -gt 0) {
            $list = @($gaps.Platform | Select-Object -Unique)
            $platforms = if ($list.Count -gt 1) { ($list[0..($list.Count - 2)] -join ', ') + ' and ' + $list[-1] } else { $list[0] }
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gaps.Count 'compliance policy' 'compliance policies') $(if ($gaps.Count -eq 1) { 'requires' } else { 'require' }) a device threat level on $platforms, but no enabled mobile threat defense connector sends threat data for that platform. The threat level is then not enforced, or devices cannot become compliant when the connector requires partner data.$unassignedNote" -Table $table -Expected 'For every platform whose assigned compliance policy requires a device threat level, a mobile threat defense connector is Enabled with that platform turned on, and it keeps sending heartbeats.' -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "Every assigned compliance policy that requires a device threat level gets threat data from an enabled connector for its platform.$unassignedNote" -Table $table -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Mobile threat defense connectors could not be read: $($_.Exception.Message)" }
}

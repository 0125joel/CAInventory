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
        $defender = 'fc780465-2017-40d4-a0c5-307022471b92'
        $number = 0
        $described = @(foreach ($connector in $connectors) {
            $number++
            $state = [string](Get-CAInvProperty $connector 'partnerState' '')
            $name = [string](Get-CAInvProperty $connector 'partnerDisplayName' '')
            if (-not $name) { $name = if ($connector.id -eq $defender) { 'Microsoft Defender for Endpoint' } else { "Mobile threat defense connector $number" } }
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
        function Test-Device10Covers($Item, $Platform, $Asks) {
            if ($Item.State -ne 'enabled') { return $false }
            # Learn: only Microsoft Defender for Endpoint gives the machine risk score.
            if ($Asks -eq 'Machine risk score' -and $Item.Connector.id -ne $defender) { return $false }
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
        # Android and iOS have a second setting, the machine risk score of Microsoft Defender for Endpoint.
        # For Windows that score is the only one, in the property that holds the threat level elsewhere (Learn, Windows compliance settings).
        function Get-Device10Demand($Policy) {
            if (Get-CAInvProperty $Policy 'deviceThreatProtectionEnabled' $false) { if ((Get-Device10Platform $Policy) -eq 'Windows') { 'Machine risk score' } else { 'Device threat level' } }
            if ([string](Get-CAInvProperty $Policy 'advancedThreatProtectionRequiredSecurityLevel' '') -in 'secured', 'low', 'medium', 'high') { 'Machine risk score' }
        }
        $requiring = @($policies | Where-Object { @(Get-Device10Demand $_).Count -gt 0 })
        # An assignment that only excludes a group assigns nothing, as in Device-02.
        $usesThreatProtection = @($requiring | Where-Object { @(Get-CAInvProperty $_ 'assignments' @() | Where-Object { [string](Get-CAInvProperty $_ 'target.@odata.type' '') -ne '#microsoft.graph.exclusionGroupAssignmentTarget' }).Count -gt 0 })
        $unassigned = @($requiring | Where-Object { $_ -notin $usesThreatProtection })
        $facts = [ordered]@{}
        if ($unassigned.Count -gt 0) { $facts['Not counted'] = "$(@($unassigned | ForEach-Object { [string]$_.displayName }) -join ', '): $(if ($unassigned.Count -eq 1) { 'requires' } else { 'require' }) a threat level or machine risk score but $(if ($unassigned.Count -eq 1) { 'is' } else { 'are' }) not assigned." }
        if ($described.Count -eq 0) { $facts['Connectors'] = 'None.' }
        $evidence = @($connectors | ForEach-Object { [pscustomobject]@{
            id = $_.id; partnerDisplayName = Get-CAInvProperty $_ 'partnerDisplayName'; partnerState = $_.partnerState; lastHeartbeatDateTime = Get-CAInvProperty $_ 'lastHeartbeatDateTime'
            androidEnabled = Get-CAInvProperty $_ 'androidEnabled'; iosEnabled = Get-CAInvProperty $_ 'iosEnabled'; windowsEnabled = Get-CAInvProperty $_ 'windowsEnabled'; macEnabled = Get-CAInvProperty $_ 'macEnabled'
            partnerUnresponsivenessThresholdInDays = Get-CAInvProperty $_ 'partnerUnresponsivenessThresholdInDays'
        } })
        $connectorRows = @($described | ForEach-Object { [pscustomobject]@{ Connector = $_.Name; State = $_.StateText; 'Last heartbeat' = $_.Heartbeat } })

        $raw = @([pscustomobject]@{ connectors = @($evidence); compliancePolicies = @($requiring) })

        if ($usesThreatProtection.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No policy requires a threat level' -Summary 'No assigned compliance policy requires a device threat level or machine risk score, so no mobile threat defense connector is tested here.' -Table $connectorRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: no assigned compliance policy requires a device threat level or machine risk score.' }

        $rows = @(foreach ($policy in $usesThreatProtection) {
            $platform = Get-Device10Platform $policy
            foreach ($asks in Get-Device10Demand $policy) {
                $covering = @($described | Where-Object { Test-Device10Covers $_ $platform $asks })
                [pscustomobject]@{
                    Id = [string]$policy.id
                    'Compliance policy' = [string]$policy.displayName
                    Platform = $platform
                    Requires = $asks
                    'Threat data from' = $(if ($covering.Count -gt 0) { ($covering.Name -join ', ') } elseif ($asks -eq 'Machine risk score') { 'Defender connector not enabled for this platform' } else { 'No enabled connector for this platform' })
                    Covered = ($covering.Count -gt 0)
                }
            }
        })
        $gaps = @($rows | Where-Object { -not $_.Covered })
        $table = @($rows | ForEach-Object { [pscustomobject]@{ 'Compliance policy' = $_.'Compliance policy'; Platform = $_.Platform; Requires = $_.Requires; 'Threat data from' = $_.'Threat data from' } })
        if ($gaps.Count -gt 0) {
            $list = @($gaps.Platform | Select-Object -Unique)
            $platforms = if ($list.Count -gt 1) { ($list[0..($list.Count - 2)] -join ', ') + ' and ' + $list[-1] } else { $list[0] }
            $facts['Effect'] = 'What the policies require is not enforced, or devices cannot become compliant when the connector requires partner data.'
            $names = @($gaps | ForEach-Object 'Compliance policy' | Select-Object -Unique)
            $gapCount = @($gaps | Group-Object Id, 'Compliance policy').Count
            $onlyScore = @($gaps | Where-Object Requires -ne 'Machine risk score').Count -eq 0
            $known = @($list | Where-Object { $_ -ne 'Other' })
            $steps = @(
                if ($known.Count -gt 0) {
                    'In the Microsoft Intune admin center, go to **Tenant administration** > **Connectors and tokens** > **Mobile Threat Defense**.'
                    if ($onlyScore) { 'Add or open **Microsoft Defender for Endpoint**: no other connector gives a machine risk score. Also turn on the connection with Intune in the Defender portal.' }
                    else { 'Add the connector, or open it. For Microsoft Defender for Endpoint, which is the only one for a machine risk score, also turn on the connection with Intune in the Defender portal.' }
                    "Turn on the connection for $($known -join ', ')."
                    'Check that the status is **Enabled** and has a recent synchronization.'
                }
                "Do you not use this$(if ($known.Count -lt $list.Count) { ', or is the platform not supported' })? Remove the threat level or machine risk score from $(Format-CAInvFixName $names)."
            )
            $fix = Format-CAInvFix -Goal $(if ($known.Count -eq 0) { 'remove the requirement that no connector can supply.' } else { "send threat data to the compliance policies for $platforms." }) -Steps $steps -Link ([ordered]@{ 'Enable the Mobile Threat Defense connector' = 'https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $gapCount 'compliance policy' 'compliance policies') $(if ($gapCount -eq 1) { 'requires' } else { 'require' }) $(if ($onlyScore) { 'a machine risk score' } elseif (@($gaps | Where-Object Requires -eq 'Machine risk score').Count -gt 0) { 'a device threat level or machine risk score' } else { 'a device threat level' }) on $platforms, but no enabled connector sends it." -Table $table -UserTable $connectorRows -Fact $facts -Expected 'For every platform whose assigned compliance policy requires a device threat level or machine risk score, a mobile threat defense connector is Enabled with that platform turned on, and it keeps sending heartbeats.' -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Every assigned compliance policy that requires a device threat level or machine risk score gets threat data from an enabled connector for its platform.' -Table $table -UserTable $connectorRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Mobile threat defense connectors could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}

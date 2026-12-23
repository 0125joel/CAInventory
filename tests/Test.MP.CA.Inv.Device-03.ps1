function Test-MpCAInvDevice03 {
    [MaesterTest(Id='MP.CA.Inv.Device-03',Title='Compliance status of devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,model,complianceState,lastSyncDateTime')
        if ($devices.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No managed devices' -Summary 'No Intune managed devices exist, so device compliance could not be assessed.' }
        $compliant = @($devices | Where-Object { $_.complianceState -eq 'compliant' })
        $nonCompliant = @($devices | Where-Object { $_.complianceState -ne 'compliant' })
        # Rounded down, so a tenant with one non-compliant device never reads 100 percent.
        $percent = [math]::Floor($compliant.Count * 1000 / $devices.Count) / 10
        $percentText = $percent.ToString([cultureinfo]::InvariantCulture)
        $summary = "$($compliant.Count) of $(Format-CAInvCount $devices.Count 'managed device') ($percentText percent) $(if ($compliant.Count -eq 1 -or $devices.Count -eq 1) { 'is' } else { 'are' }) compliant."
        if ($nonCompliant.Count -eq 0) {
            $rows = @([pscustomobject]@{ 'Compliance state' = 'Compliant'; Devices = $devices.Count })
            return Complete-CAInvTest -Passed $true -Summary $summary -Table $rows
        }
        # Policies that block a device that is not compliant: with OR, another control is a way around it.
        $requiring = @(Read-CAInvGraph 'identity/conditionalAccess/policies' | Where-Object {
            $controls = @(Get-CAInvProperty $_ 'grantControls.builtInControls' @())
            $others = @($controls | Where-Object { $_ -and $_ -ne 'compliantDevice' }).Count + @(Get-CAInvProperty $_ 'grantControls.termsOfUse' @() | Where-Object { $_ }).Count +
                [int][bool](Get-CAInvProperty $_ 'grantControls.authenticationStrength.id' '')
            # The policy must target Resources (formerly cloud apps), not an authentication context or user actions.
            $targetsApps = @(Get-CAInvProperty $_ 'conditions.applications.includeApplications' @() | Where-Object { $_ -and $_ -ne 'None' }).Count -gt 0
            $targetsContext = @(Get-CAInvProperty $_ 'conditions.applications.includeAuthenticationContextClassReferences' @() | Where-Object { $_ }).Count -gt 0
            $targetsActions = @(Get-CAInvProperty $_ 'conditions.applications.includeUserActions' @() | Where-Object { $_ }).Count -gt 0
            (Test-CAInvPolicyEnabled $_) -and 'compliantDevice' -in $controls -and
                $targetsApps -and -not $targetsContext -and -not $targetsActions -and
                -not ([string](Get-CAInvProperty $_ 'grantControls.operator' '') -eq 'OR' -and $others -gt 0)
        })
        # A policy that applies to nobody blocks no device.
        $nobody = @{}
        $requiring = @($requiring | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_) -ne 'Yes' })
        # Learn (policy-agent-user): agents can meet a compliant-device policy only from a Windows 365 Cloud PC for Agents.
        $agentsOnly = @{}
        foreach ($policy in $requiring) {
            $nobody[[string]$policy.id] = Get-CAInvPolicyReachesNobody -Policy $policy -People
            $agentsOnly[[string]$policy.id] = $nobody[[string]$policy.id] -eq 'Yes'
        }
        $recentDays = 30
        $cutoff = [datetimeoffset]::UtcNow.AddDays(-$recentDays)
        $evidence = @($nonCompliant | ForEach-Object {
            $device = $_
            $os = [string](Get-CAInvProperty $device 'operatingSystem' '')
            $platform = if ($os -match '^(?i)windows') { 'windows' } elseif ($os -match '^(?i)(ios|ipados)') { 'iOS' } elseif ($os -match '^(?i)android') { 'android' } elseif ($os -match '^(?i)mac') { 'macOS' } elseif ($os -match '^(?i)linux') { 'linux' } else { 'unknown' }
            $last = Get-CAInvProperty $device 'lastSyncDateTime'
            $parsed = [datetimeoffset]::MinValue
            if ($last -is [datetime]) { $parsed = [datetimeoffset]::new($last.ToUniversalTime()) }
            elseif ($last) { [void][datetimeoffset]::TryParse([string]$last, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed) }
            $inUse = if ($parsed -gt [datetimeoffset]::MinValue) { $parsed -ge $cutoff } else { $null }
            $certain = [System.Collections.Generic.List[object]]::new()
            $perhaps = [System.Collections.Generic.List[object]]::new()
            $roleDoubt = $false
            $platformDoubt = $false
            $agentDoubt = $false
            $model = [string](Get-CAInvProperty $device 'model' '')
            foreach ($policy in $requiring) {
                $include = @(Get-CAInvProperty $policy 'conditions.platforms.includePlatforms' @())
                $exclude = @(Get-CAInvProperty $policy 'conditions.platforms.excludePlatforms' @())
                $coversAll = $include.Count -eq 0 -or 'all' -in $include
                if ($agentsOnly[[string]$policy.id]) {
                    # Whether an agent works on the device is not read, so such a policy never proves that the device is blocked.
                    if ((-not $model -or $model -match 'Cloud PC|Windows 365') -and $platform -in 'windows', 'unknown' -and ($coversAll -or 'windows' -in $include) -and 'windows' -notin $exclude) { $perhaps.Add($policy); $agentDoubt = $true }
                }
                elseif ($nobody[[string]$policy.id] -eq 'Unknown') {
                    if ($platform -eq 'unknown' -or (($coversAll -or $platform -in $include) -and $platform -notin $exclude)) {
                        $perhaps.Add($policy)
                        $roleDoubt = $true
                        if ($platform -eq 'unknown' -and -not ($coversAll -and $exclude.Count -eq 0)) { $platformDoubt = $true }
                    }
                }
                elseif ($platform -eq 'unknown') {
                    if ($coversAll -and $exclude.Count -eq 0) { $certain.Add($policy) } else { $perhaps.Add($policy); $platformDoubt = $true }
                }
                elseif (($coversAll -or $platform -in $include) -and $platform -notin $exclude) { $certain.Add($policy) }
            }
            [pscustomobject]@{
                Id = $device.id; Device = $(if ($device.deviceName) { [string]$device.deviceName } else { [string]$device.id })
                Platform = $(if ($os) { $os } else { 'Unknown' }); PlatformKnown = $platform -ne 'unknown'; State = [string](Get-CAInvProperty $device 'complianceState' 'unknown')
                LastSync = $(if ($parsed -gt [datetimeoffset]::MinValue) { $parsed.UtcDateTime.ToString('yyyy-MM-dd') } else { 'Not known' })
                InUse = $inUse; Policies = @($certain | ForEach-Object { $_.displayName }); PossiblePolicies = @($perhaps | ForEach-Object { $_.displayName }); RoleDoubt = $roleDoubt; AgentDoubt = $agentDoubt; PlatformDoubt = $platformDoubt
            }
        })
        # Microsoft: noncompliant is blocked, inGracePeriod still has access. The other states do not say which it is.
        $blocked = @($evidence | Where-Object { $_.State -eq 'noncompliant' -and $_.InUse -eq $true -and $_.Policies.Count -gt 0 })
        $blockedIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($blocked | ForEach-Object { [string]$_.Id }), [System.StringComparer]::OrdinalIgnoreCase)
        $unclear = @($evidence | Where-Object {
            -not $blockedIds.Contains([string]$_.Id) -and $_.InUse -ne $false -and ($_.Policies.Count + $_.PossiblePolicies.Count) -gt 0 -and $_.State -ne 'inGracePeriod'
        })
        $rows = @($evidence | Sort-Object @{ Expression = { -not $blockedIds.Contains([string]$_.Id) } }, State, Device | ForEach-Object {
            [pscustomobject]@{
                Device = $_.Device; Platform = $_.Platform; 'Compliance state' = (Get-Culture).TextInfo.ToTitleCase($_.State)
                'Last sync' = $_.LastSync; 'Blocked by' = $(if ($blockedIds.Contains([string]$_.Id)) { $_.Policies } else { '' })
            }
        })
        if ($blocked.Count -gt 0) {
            $affected = @($requiring | Where-Object { $_.displayName -in @($blocked.Policies) })
            return Complete-CAInvTest -Passed $false -Summary "$summary $(Format-CAInvCount $blocked.Count 'device') used in the last $recentDays days $(if ($blocked.Count -eq 1) { 'is' } else { 'are' }) not compliant and can be blocked by a policy that requires a compliant device." -Table $rows -MaxRows 50 -Expected "Every managed device used in the last $recentDays days is compliant or in its grace period, on each platform where a policy requires a compliant device." -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($unclear.Count -gt 0) {
            $missing = @(
                if (@($unclear | Where-Object { $_.State -ne 'noncompliant' }).Count -gt 0) { "a decided compliance state ($((@($unclear | Where-Object { $_.State -ne 'noncompliant' } | ForEach-Object { $_.State }) | Sort-Object -Unique) -join ', '))" }
                if (@($unclear | Where-Object { $_.PlatformDoubt -and $_.Policies.Count -eq 0 }).Count -gt 0) { 'a platform' }
                if (@($unclear | Where-Object { $null -eq $_.InUse }).Count -gt 0) { 'a last sync date' }
            )
            $noData = @($unclear | Where-Object { $_.State -ne 'noncompliant' -or $null -eq $_.InUse -or ($_.PlatformDoubt -and $_.Policies.Count -eq 0) }).Count
            $roleNote = if (@($unclear | Where-Object { $_.RoleDoubt -and $_.Policies.Count -eq 0 }).Count -gt 0) { ' It is not known whether a policy that requires a compliant device applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.' } else { '' }
            if (@($unclear | Where-Object { $_.AgentDoubt -and $_.Policies.Count -eq 0 }).Count -gt 0) { $roleNote += ' A policy requires a compliant device for the accounts of agents only; whether an agent works on such a device is not read.' }
            $summary += if ($missing.Count -gt 0) { " No device is proven to be blocked, but Intune does not report $($missing -join ', ') for $(Format-CAInvCount $noData 'device') that a policy may require to be compliant." } else { ' No device is proven to be blocked.' }
            return Complete-CAInvTest -Skipped -SkipReason $(if ($missing.Count -gt 0) { 'Device data not known' } else { 'Users of a policy not known' }) -Summary "$summary$roleNote" -Table $rows -MaxRows 50 -Evidence $evidence
        }
        $why = if ($requiring.Count -eq 0) { 'No policy that is on and applies to anybody requires a compliant device, so none of the others is blocked.' } else { "None of the others is a noncompliant device that was used in the last $recentDays days on a platform where a policy requires a compliant device." }
        Complete-CAInvTest -Passed $true -Summary "$summary $why" -Table $rows -MaxRows 50 -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-device compliance could not be assessed: $($_.Exception.Message)" }
}

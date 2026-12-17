function Test-MpCAInvDevice03 {
    [MaesterTest(Id='MP.CA.Inv.Device-03',Title='Compliance status of devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,complianceState,lastSyncDateTime')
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
            (Test-CAInvPolicyEnabled $_) -and 'compliantDevice' -in $controls -and
                -not ([string](Get-CAInvProperty $_ 'grantControls.operator' '') -eq 'OR' -and $others -gt 0)
        })
        $recentDays = 30
        $cutoff = [datetimeoffset]::UtcNow.AddDays(-$recentDays)
        $evidence = @($nonCompliant | ForEach-Object {
            $device = $_
            $os = [string](Get-CAInvProperty $device 'operatingSystem' '')
            $platform = if ($os -eq 'iPadOS') { 'iOS' } else { $os }
            $last = Get-CAInvProperty $device 'lastSyncDateTime'
            $parsed = [datetimeoffset]::MinValue
            if ($last -is [datetime]) { $parsed = [datetimeoffset]::new($last.ToUniversalTime()) }
            elseif ($last) { [void][datetimeoffset]::TryParse([string]$last, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed) }
            $policies = @($requiring | Where-Object {
                $include = @(Get-CAInvProperty $_ 'conditions.platforms.includePlatforms' @())
                ($include.Count -eq 0 -or 'all' -in $include -or $platform -in $include) -and $platform -notin @(Get-CAInvProperty $_ 'conditions.platforms.excludePlatforms' @())
            })
            [pscustomobject]@{
                Id = $device.id; Device = $(if ($device.deviceName) { [string]$device.deviceName } else { [string]$device.id })
                Platform = $(if ($os) { $os } else { 'Unknown' }); State = [string](Get-CAInvProperty $device 'complianceState' 'unknown')
                LastSync = $(if ($parsed -gt [datetimeoffset]::MinValue) { $parsed.UtcDateTime.ToString('yyyy-MM-dd') } else { 'Not known' })
                InUse = $parsed -ge $cutoff; Policies = @($policies | ForEach-Object { $_.displayName })
            }
        })
        # Microsoft: noncompliant is blocked, inGracePeriod still has access. The other states do not say which it is.
        $atRisk = @($evidence | Where-Object { $_.InUse -and $_.Policies.Count -gt 0 })
        $blocked = @($atRisk | Where-Object State -eq 'noncompliant')
        $unclear = @($atRisk | Where-Object { $_.State -notin @('noncompliant', 'inGracePeriod') })
        $rows = @($evidence | Sort-Object @{ Expression = { $_.Id -notin @($blocked.Id) } }, State, Device | ForEach-Object {
            [pscustomobject]@{
                Device = $_.Device; Platform = $_.Platform; 'Compliance state' = (Get-Culture).TextInfo.ToTitleCase($_.State)
                'Last sync' = $_.LastSync; 'Blocked by' = $(if ($_.Id -in @($blocked.Id)) { $_.Policies } else { '' })
            }
        })
        if ($blocked.Count -gt 0) {
            $affected = @($requiring | Where-Object { $_.displayName -in @($blocked.Policies) })
            return Complete-CAInvTest -Passed $false -Summary "$summary $(Format-CAInvCount $blocked.Count 'device') used in the last $recentDays days $(if ($blocked.Count -eq 1) { 'is' } else { 'are' }) not compliant and can be blocked by a policy that requires a compliant device." -Table $rows -MaxRows 50 -Expected "Every managed device used in the last $recentDays days is compliant or in its grace period, on each platform where a policy requires a compliant device." -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($unclear.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Compliance state not decided' -Summary "$summary No device in use is noncompliant, but Intune reports no decided state for $(Format-CAInvCount $unclear.Count 'device') that a policy requires to be compliant ($((@($unclear.State) | Sort-Object -Unique) -join ', '))." -Table $rows -MaxRows 50 -Evidence $evidence
        }
        $why = if ($requiring.Count -eq 0) { 'No policy that is on requires a compliant device, so none of the others is blocked.' } else { "None of the others is a noncompliant device that was used in the last $recentDays days on a platform where a policy requires a compliant device." }
        Complete-CAInvTest -Passed $true -Summary "$summary $why" -Table $rows -MaxRows 50 -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-device compliance could not be assessed: $($_.Exception.Message)" }
}

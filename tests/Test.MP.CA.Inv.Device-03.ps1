function Test-MpCAInvDevice03 {
    [MaesterTest(Id='MP.CA.Inv.Device-03',Title='Compliance status of devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Device',Severity='Info',Mitre='None',Service='Graph',Tag=('Device','Rollout'),Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,complianceState')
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
        $rows = @($nonCompliant | Sort-Object { [string](Get-CAInvProperty $_ 'complianceState' 'unknown') }, deviceName | ForEach-Object {
            [pscustomobject]@{
                Device = $(if ($_.deviceName) { [string]$_.deviceName } else { [string]$_.id })
                Platform = $(if ($_.operatingSystem) { [string]$_.operatingSystem } else { 'Unknown' })
                'Compliance state' = (Get-Culture).TextInfo.ToTitleCase([string](Get-CAInvProperty $_ 'complianceState' 'unknown'))
            }
        })
        Complete-CAInvTest -Investigate -Summary "$summary $(Format-CAInvCount $nonCompliant.Count 'device') $(if ($nonCompliant.Count -eq 1) { 'is' } else { 'are' }) not compliant and can be blocked by a policy that requires a compliant device." -Table $rows -MaxRows 50 -Expected 'Every managed device is compliant, so a compliant-device grant blocks no managed device.' -Evidence $nonCompliant
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-device compliance could not be assessed: $($_.Exception.Message)" }
}

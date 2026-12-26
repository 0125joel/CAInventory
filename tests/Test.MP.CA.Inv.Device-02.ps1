function Test-MpCAInvDevice02 {
    [MaesterTest(Id='MP.CA.Inv.Device-02',Title='Compliance policy per platform',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Policy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All'
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1') }
        $compliancePolicies = @()
        $coverage = Read-CAInvComplianceByPlatform -Policy ([ref]$compliancePolicies)
        # A platform needs a compliance policy only when Intune manages a device on it. Without such a device a policy protects nothing.
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,operatingSystem')
        $platforms = @('Windows', 'iOS', 'Android', 'macOS')
        $count = @{ Windows = 0; iOS = 0; Android = 0; macOS = 0 }
        # Another operating system, such as Linux, is shown but not judged: its compliance policies are not read.
        $other = [ordered]@{}
        foreach ($device in $devices) {
            $os = [string](Get-CAInvProperty $device 'operatingSystem' '')
            $platform = switch -Regex ($os) {
                '^windows' { 'Windows'; break }
                '^(ios|ipados)' { 'iOS'; break }
                '^android' { 'Android'; break }
                '^mac' { 'macOS'; break }
                default { $null }
            }
            if ($platform) { $count[$platform]++ }
            else { $name = $(if ($os) { $os } else { 'Not reported' }); $other[$name] = 1 + [int]$other[$name] }
        }
        $rated = @($platforms | Where-Object { $count[$_] -gt 0 })
        $unrated = @($platforms | Where-Object { $count[$_] -eq 0 })
        $missing = @($rated | Where-Object { -not $coverage[$_] })
        $rows = @($platforms | ForEach-Object { [pscustomobject]@{ Platform = $_; 'Assigned compliance policy' = $(if ($coverage[$_]) { 'Yes' } else { 'None' }); 'Managed devices' = $count[$_]; Result = $(if ($count[$_] -eq 0) { 'Not judged: no devices' } elseif ($coverage[$_]) { 'OK' } else { 'Missing' }) } })
        $rows += @($other.Keys | ForEach-Object { [pscustomobject]@{ Platform = $_; 'Assigned compliance policy' = 'Not read'; 'Managed devices' = $other[$_]; Result = 'Not judged: not checked' } })
        $otherNote = if ($other.Count -gt 0) { " Not checked: devices with $((@($other.Keys | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ', '))." } else { '' }
        $evidence = @([pscustomobject]@{ compliancePolicies = @($compliancePolicies); managedDevices = @($devices | Select-Object -First 500); platforms = $rows })
        if ($rated.Count -eq 0) {
            return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'No managed devices on these platforms' -Summary "Intune manages no Windows, iOS, Android or macOS device, so no platform could be assessed.$otherNote" -Table $rows -Evidence $evidence -Fix 'Nothing to fix: Intune manages no device on these platforms.'
        }
        $note = if ($unrated.Count -gt 0) { " Not judged, because Intune manages no device on $($unrated -join ', ')." } else { '' }
        $note += $otherNote
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "Every $(if ($other.Count -gt 0) { 'checked ' })platform with managed devices ($($rated -join ', ')) has an assigned compliance policy.$note" -Table $rows -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $summary = "$($missing -join ' and ') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) managed devices but no assigned compliance policy.$note"
        $fix = Format-CAInvFix -Goal "assign a compliance policy for $($missing -join ' and ')." -Steps @(
            "In the Microsoft Intune admin center, go to **Devices** > **Compliance**. Assign the policy you have for $($missing -join ' and '), or create one."
            'Set what a safe device needs at least, such as encryption, a minimum version and a passcode.'
            'Under **Actions for noncompliance**, give people a few days before a device counts as not compliant.'
            'Under **Assignments**, include the users or devices of this platform. An assignment that only excludes groups does not count.'
        ) -WatchOut @(
            'A device that fails the new policy becomes not compliant and can be blocked by Conditional Access.'
            'A platform managed by a partner, such as Jamf, gets its compliance from the partner and can stay Failed.'
        ) -Link ([ordered]@{ 'Create a compliance policy' = 'https://learn.microsoft.com/en-us/intune/device-security/compliance/create-policy' })
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact ([ordered]@{ Effect = 'A device without a compliance policy is blocked by a compliant-device grant or gets in unchecked. `MP.CA.Inv.Device-05` judges the setting that decides.' }) -Expected 'Each platform that has Intune managed devices has at least one compliance policy assigned to users or devices.' -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance policies could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}

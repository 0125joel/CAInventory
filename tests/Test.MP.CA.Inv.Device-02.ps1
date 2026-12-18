function Test-MpCAInvDevice02 {
    [MaesterTest(Id='MP.CA.Inv.Device-02',Title='Compliance policy per platform',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Policy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $coverage = Read-CAInvComplianceByPlatform
        # A platform needs a compliance policy only when Intune manages a device on it. Without such a device a policy protects nothing.
        $devices = @(Read-CAInvGraph 'deviceManagement/managedDevices?$select=id,operatingSystem')
        $platforms = @('Windows', 'iOS', 'Android', 'macOS')
        $count = @{ Windows = 0; iOS = 0; Android = 0; macOS = 0 }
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
        }
        $rated = @($platforms | Where-Object { $count[$_] -gt 0 })
        $unrated = @($platforms | Where-Object { $count[$_] -eq 0 })
        $missing = @($rated | Where-Object { -not $coverage[$_] })
        $rows = @($platforms | ForEach-Object { [pscustomobject]@{ Platform = $_; 'Assigned compliance policy' = $(if ($coverage[$_]) { 'Yes' } else { 'None' }); 'Managed devices' = $count[$_] } })
        if ($rated.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No managed devices on these platforms' -Summary 'Intune manages no Windows, iOS, Android or macOS device, so no platform could be assessed.' -Table $rows
        }
        $note = if ($unrated.Count -gt 0) { " Not judged, because Intune manages no device on $($unrated -join ', ')." } else { '' }
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "Every platform with managed devices ($($rated -join ', ')) has an assigned compliance policy.$note" -Table $rows -Evidence $rows
        }
        $summary = "$($missing -join ' and ') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) managed devices but no assigned compliance policy, so a 'require compliant device' grant cannot be met there.$note"
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Each platform that has Intune managed devices has at least one compliance policy assigned to users or devices.' -Evidence $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance policies could not be assessed: $($_.Exception.Message)" }
}

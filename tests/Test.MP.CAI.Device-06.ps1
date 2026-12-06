function Test-MpCaiDevice06 {
    [MaesterTest(Id='MP.CAI.Device-06',Title='Validity period of the compliance status',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) {
            return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected; this compliance setting cannot be assessed.'
        }
        $settings = @(Read-CaiGraph 'deviceManagement/settings' -ApiVersion beta)
        if ($settings.Count -ne 1) { throw 'Device management did not return exactly one settings object.' }
        $value = Get-CaiProperty $settings[0] 'deviceComplianceCheckinThresholdDays'
        if ($null -eq $value) { return Complete-CaiTest -Skipped -Summary 'The compliance check-in threshold was not returned.' }
        $days = [int]::Parse([string]$value)
        if ($days -gt 30) {
            return Complete-CaiTest -Investigate -Summary "Compliance remains valid for $days days; review the extended period."
        }
        Complete-CaiTest -Passed $true -Summary "Compliance remains valid for $days days. This check uses CAInventory's 30-day criterion, not a 7-day benchmark."
    }
    catch { Complete-CaiTest -Investigate -Summary "Compliance validity could not be assessed: $($_.Exception.Message)" }
}

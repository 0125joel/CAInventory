function Test-MpCaiDevice02 {
    [MaesterTest(Id='MP.CAI.Device-02',Title='Compliance policy per platform',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) { return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $coverage = Read-CaiComplianceByPlatform
        $platforms = @('Windows', 'iOS', 'Android', 'macOS')
        $missing = @($platforms | Where-Object { -not $coverage[$_] })
        Complete-CaiTest -Passed ($missing.Count -eq 0) -Summary "Platforms with no assigned compliance policy: $($missing -join ', '). Assignment existence does not establish full coverage." -Evidence $missing
    }
    catch { Complete-CaiTest -Investigate -Summary "Compliance policies could not be assessed: $($_.Exception.Message)" }
}

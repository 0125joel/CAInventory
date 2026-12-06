function Test-MpCAInvDevice02 {
    [MaesterTest(Id='MP.CA.Inv.Device-02',Title='Compliance policy per platform',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $coverage = Read-CAInvComplianceByPlatform
        $platforms = @('Windows', 'iOS', 'Android', 'macOS')
        $missing = @($platforms | Where-Object { -not $coverage[$_] })
        Complete-CAInvTest -Passed ($missing.Count -eq 0) -Summary "Platforms with no assigned compliance policy: $($missing -join ', '). Assignment existence does not establish full coverage." -Evidence $missing
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance policies could not be assessed: $($_.Exception.Message)" }
}

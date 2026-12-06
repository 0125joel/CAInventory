function Test-MpCaiDevice04 {
    [MaesterTest(Id='MP.CAI.Device-04',Title='CA requires a compliant device with no platform policy',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) { return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $coverage = Read-CaiComplianceByPlatform
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $allPlatforms = @('Windows', 'iOS', 'Android', 'macOS')
        $names = @{ windows='Windows'; windowsPhone='Windows'; iOS='iOS'; android='Android'; macOS='macOS' }
        $gaps = @(foreach ($policy in $policies) {
            $state = [string](Get-CaiProperty $policy 'state' '')
            if ($state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) { throw "Unknown Conditional Access policy state '$state'." }
            if ($state -ne 'enabled') { continue }
            $controls = @(Get-CaiProperty $policy 'grantControls.builtInControls' @())
            if ('compliantDevice' -notin $controls) { continue }
            $operator = [string](Get-CaiProperty $policy 'grantControls.operator' '')
            if ($operator -notin @('AND', 'OR')) { throw 'A policy requiring device compliance has an unknown grant operator.' }
            $strength = [bool](Get-CaiProperty $policy 'grantControls.authenticationStrength.id' '')
            if ($operator -eq 'OR' -and ($controls.Count + [int]$strength) -gt 1) { continue }
            if (-not (Get-CaiProperty $policy 'conditions.users')) { throw 'A relevant policy has no user conditions.' }
            $include = @(Get-CaiProperty $policy 'conditions.platforms.includePlatforms' @())
            $exclude = @(Get-CaiProperty $policy 'conditions.platforms.excludePlatforms' @())
            $target = if ($include.Count -eq 0 -or 'all' -in $include) { @($allPlatforms) } else {
                @(foreach ($item in $include) {
                    if (-not $names.ContainsKey([string]$item)) { throw "Unknown included platform '$item'." }
                    $names[[string]$item]
                })
            }
            $excluded = @(foreach ($item in $exclude) {
                if (-not $names.ContainsKey([string]$item)) { throw "Unknown excluded platform '$item'." }
                $names[[string]$item]
            })
            foreach ($platform in @($target | Sort-Object -Unique)) {
                if ($platform -notin $excluded -and -not $coverage[$platform]) {
                    [pscustomobject]@{ PolicyId=$policy.id; PolicyName=$policy.displayName; Platform=$platform }
                }
            }
        })
        if ($gaps.Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary 'Enabled Conditional Access policies require compliant devices on platforms without assigned compliance policies.' -Evidence $gaps
        }
        Complete-CaiTest -Passed $true -Summary 'No required device-compliance grant was found without an assigned policy on the assessed platforms. Assignment existence does not establish full audience coverage.'
    }
    catch { Complete-CaiTest -Investigate -Summary "Device-compliance policy dependencies could not be assessed: $($_.Exception.Message)" }
}

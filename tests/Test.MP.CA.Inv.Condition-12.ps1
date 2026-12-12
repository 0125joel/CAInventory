function Test-MpCAInvCondition12 {
    [MaesterTest(Id='MP.CA.Inv.Condition-12',Title='Global Secure Access and compliant network',Product='entra',Feature='global-secure-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='High',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $locations = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/namedLocations')
        $compliant = @($locations | Where-Object {
            (Get-CAInvProperty $_ '@odata.type' '') -match 'compliantNetworkNamedLocation'
        })
        if ($compliant.Count -eq 0) {
            return Complete-CAInvTest -Skipped -Summary 'No compliant network location exists, so Global Secure Access is not used with Conditional Access.'
        }
        $settings = @(Read-CAInvGraph -Uri 'networkAccess/settings/conditionalAccess' -ApiVersion beta)
        $signaling = [string](Get-CAInvProperty $settings[0] 'signalingStatus' '')
        $locationName = @($compliant | ForEach-Object { [string]$_.displayName }) -join ', '
        if ($settings.Count -eq 0 -or -not $signaling) {
            return Complete-CAInvTest -Investigate -Summary 'A compliant network location exists, but Global Secure Access did not return its Conditional Access signaling setting.' -Table @([pscustomobject]@{ Setting = 'Compliant network location'; Value = $locationName; Wanted = 'Exists' }, [pscustomobject]@{ Setting = 'Conditional Access signaling'; Value = 'Not returned'; Wanted = 'Enabled' }) -Expected 'The Global Secure Access Conditional Access signaling setting can be read and is enabled.'
        }
        $table = @([pscustomobject]@{ Setting = 'Compliant network location'; Value = $locationName; Wanted = 'Exists' }, [pscustomobject]@{ Setting = 'Conditional Access signaling'; Value = $signaling; Wanted = 'Enabled' })
        if ($signaling -eq 'disabled') {
            return Complete-CAInvTest -Passed $false -Summary 'A compliant network location exists, but Global Secure Access signaling for Conditional Access is disabled, so policies that use it cannot work correctly.' -Table $table -Expected 'Conditional Access signaling is enabled in Global Secure Access whenever a policy uses the compliant network location.' -Evidence $settings
        }
        if ($signaling -eq 'enabled') {
            $locationIds = @($compliant | ForEach-Object { [string]$_.id })
            # Context only: the verdict rests on the signaling setting, so a failed policy read does not change it.
            $usage = @()
            $readError = ''
            try {
                $usage = @(foreach ($policy in @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' | Where-Object { $_.state -eq 'enabled' })) {
                    $included = @(Get-CAInvProperty $policy 'conditions.locations.includeLocations' @() | Where-Object { [string]$_ -in $locationIds })
                    $excluded = @(Get-CAInvProperty $policy 'conditions.locations.excludeLocations' @() | Where-Object { [string]$_ -in $locationIds })
                    if ($included.Count -or $excluded.Count) {
                        $how = @($(if ($included.Count) { 'includes' }), $(if ($excluded.Count) { 'excludes' }) | Where-Object { $_ }) -join ' and '
                        [pscustomobject]@{ Setting = 'Enabled policy'; Value = "$($policy.displayName) ($how the location)"; Wanted = 'Context' }
                    }
                })
            }
            catch { $readError = $_.Exception.Message }
            $context = if ($readError) { "The policies that use it could not be read: $readError" }
                else { "$(Format-CAInvCount $usage.Count 'enabled policy' 'enabled policies') $(if ($usage.Count -eq 1) { 'uses' } else { 'use' }) the compliant network location." }
            return Complete-CAInvTest -Passed $true -Summary "Global Secure Access signaling for Conditional Access is enabled. $context" -Table @($table + $usage) -Evidence $settings
        }
        Complete-CAInvTest -Investigate -Summary "Global Secure Access signaling for Conditional Access is $signaling, which this check does not recognise. Check the setting in Global Secure Access." -Table $table -Expected 'Conditional Access signaling is enabled in Global Secure Access whenever a policy uses the compliant network location.' -Evidence $settings
    }
    catch { Complete-CAInvTest -Investigate -Summary "Global Secure Access could not be assessed: $($_.Exception.Message)" }
}

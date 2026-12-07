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
        Complete-CAInvTest -Investigate -Summary "Global Secure Access signaling for Conditional Access is $signaling. Check which policies use the compliant network and who they cover." -Table $table -Expected 'Every policy that uses the compliant network location covers the users and resources you intend.' -Evidence $compliant
    }
    catch { Complete-CAInvTest -Investigate -Summary "Global Secure Access could not be assessed: $($_.Exception.Message)" }
}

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
            return Complete-CAInvTest -Skipped -Summary 'No compliant network location exists, so Global Secure Access is not used with Conditional Access.' -Evidence $locations -Fix 'Nothing to fix: the compliant network is not used, so there is nothing to judge.'
        }
        $settings = @(Read-CAInvGraph -Uri 'networkAccess/settings/conditionalAccess' -ApiVersion beta)
        $signaling = [string](Get-CAInvProperty $settings[0] 'signalingStatus' '')
        $locationName = @($compliant | ForEach-Object { [string]$_.displayName }) -join ', '
        $link = [ordered]@{ 'Compliant network check' = 'https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network' }
        $evidence = @([pscustomobject]@{ signalingSettings = $settings; compliantNetworkLocations = $compliant })
        $settingStep = 'Go to **Global Secure Access** > **Settings** > **Session management** > **Adaptive access**.'
        if ($settings.Count -eq 0 -or -not $signaling) {
            return Complete-CAInvTest -Skipped -SkipReason 'Setting not returned' -Summary 'A compliant network location exists, but Global Secure Access did not return its Conditional Access signaling setting.' -Table @([pscustomobject]@{ Setting = 'Compliant network location'; Value = $locationName; Wanted = 'Exists' }, [pscustomobject]@{ Setting = 'Conditional Access signaling'; Value = 'Not returned'; Wanted = 'Enabled' }) -Evidence $evidence -Fix (Format-CAInvFix -Goal 'find out whether signaling is on.' -Steps $settingStep, 'Check that **Enable Conditional Access Signaling for Microsoft Entra ID** is on.', 'Run the test again later.' -Link $link)
        }
        $table = @([pscustomobject]@{ Setting = 'Compliant network location'; Value = $locationName; Wanted = 'Exists' }, [pscustomobject]@{ Setting = 'Conditional Access signaling'; Value = $signaling; Wanted = 'Enabled' })
        if ($signaling -in 'enabled', 'disabled') {
            $locationIds = @($compliant | ForEach-Object { [string]$_.id })
            # Context only: the verdict rests on the signaling setting, so a failed policy read does not change it.
            $usage = @()
            $linked = @()
            $readError = ''
            try {
                $linked = @(foreach ($policy in @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' | Where-Object { $_.state -eq 'enabled' })) {
                    $included = @(Get-CAInvProperty $policy 'conditions.locations.includeLocations' @() | Where-Object { [string]$_ -in $locationIds })
                    $excluded = @(Get-CAInvProperty $policy 'conditions.locations.excludeLocations' @() | Where-Object { [string]$_ -in $locationIds })
                    if ($included.Count -or $excluded.Count) {
                        $how = @($(if ($included.Count) { 'includes' }), $(if ($excluded.Count) { 'excludes' }) | Where-Object { $_ }) -join ' and '
                        $usage += [pscustomobject]@{ Setting = 'Policy that is on'; Value = "$($policy.displayName) ($how the location)"; Wanted = 'Context' }
                        $policy
                    }
                })
            }
            catch { $readError = $_.Exception.Message }
            $evidence = @([pscustomobject]@{ signalingSettings = $settings; compliantNetworkLocations = $compliant; policiesUsingThem = @(Get-CAInvPolicyEvidence $linked) })
            $facts = [ordered]@{}
            if ($readError) { $facts['Policies'] = "The policies that use the location could not be read: $readError" }
            $used = "$(Format-CAInvCount $linked.Count 'policy that is on uses' 'policies that are on use') the compliant network location."
            if ($signaling -eq 'disabled') {
                $context = if ($readError) { '' } else { " $used" }
                $watch = @('Clients must send their traffic through Global Secure Access before a policy requires the compliant network, or users are blocked.')
                if ($linked.Count -gt 0) { $watch += "Check what $(Format-CAInvFixName @($linked | ForEach-Object displayName)) does to users once the location is recognised." }
                $fix = Format-CAInvFix -Goal 'turn on Conditional Access signaling in Global Secure Access.' -Steps $settingStep, 'Turn on **Enable Conditional Access Signaling for Microsoft Entra ID**.', 'Check with one user that the sign-in log shows the compliant network.' -WatchOut $watch -Link $link
                return Complete-CAInvTest -Passed $false -Summary "Conditional Access signaling is disabled in Global Secure Access, so the compliant network does not work.$context" -Table @($table + $usage) -Fact $facts -Expected 'Conditional Access signaling is enabled in Global Secure Access.' -AffectedObjects $linked -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
            }
            $context = if ($readError) { '' } else { " $used" }
            return Complete-CAInvTest -Passed $true -Summary "Global Secure Access signaling for Conditional Access is enabled.$context" -Table @($table + $usage) -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        Complete-CAInvTest -Skipped -SkipReason 'Unknown setting value' -Summary "Global Secure Access signaling for Conditional Access is $signaling, which this check does not recognise." -Table $table -Evidence $evidence -Fix (Format-CAInvFix -Goal 'check the setting by hand.' -Steps $settingStep, 'Check that **Enable Conditional Access Signaling for Microsoft Entra ID** is on.' -Link $link)
    }
    catch { Complete-CAInvTest -Investigate -Summary "Global Secure Access could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'NetworkAccess.Read.All') }
}

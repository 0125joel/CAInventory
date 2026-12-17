function Test-MpCAInvCondition03 {
    [MaesterTest(Id='MP.CA.Inv.Condition-03',Title='Session controls',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-session',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $controls = @('signInFrequency', 'persistentBrowser', 'applicationEnforcedRestrictions', 'cloudAppSecurity')
        $withControls = @($policies | Where-Object {
            $policy = $_
            @($controls | Where-Object { Get-CAInvProperty $policy "sessionControls.$_.isEnabled" $false }).Count -gt 0
        })
        $expected = 'Decide how long a session should last and set sign-in frequency or a persistent browser session in the policies that need it.'
        if ($withControls.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No policy sets a session control, so every session lasts as long as the defaults allow.' -Expected $expected
        }
        function Get-SessionText($Policy) {
            $parts = [System.Collections.Generic.List[string]]::new()
            if (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false) {
                if ([string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -eq 'everyTime') { $parts.Add('Sign-in frequency: every time') }
                else {
                    $value = Get-CAInvProperty $Policy 'sessionControls.signInFrequency.value' ''
                    $type = Get-CAInvProperty $Policy 'sessionControls.signInFrequency.type' ''
                    $parts.Add("Sign-in frequency: every $value $type")
                }
            }
            if (Get-CAInvProperty $Policy 'sessionControls.persistentBrowser.isEnabled' $false) {
                $mode = [string](Get-CAInvProperty $Policy 'sessionControls.persistentBrowser.mode' '')
                $parts.Add($(if ($mode -eq 'never') { 'Browser session: never persistent' } elseif ($mode -eq 'always') { 'Browser session: always persistent' } else { 'Persistent browser session' }))
            }
            if (Get-CAInvProperty $Policy 'sessionControls.applicationEnforcedRestrictions.isEnabled' $false) { $parts.Add('App enforced restrictions') }
            if (Get-CAInvProperty $Policy 'sessionControls.cloudAppSecurity.isEnabled' $false) { $parts.Add('Defender for Cloud Apps') }
            $parts -join '; '
        }
        $rows = @($withControls | Sort-Object @{ Expression = { $_.state -ne 'enabled' } }, displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            [pscustomobject]@{
                Policy = $row.Policy; State = $row.State; 'Session controls' = Get-SessionText $_
                Counted = $(if ($_.state -eq 'enabled') { 'Yes' } else { 'No, the policy is not on' })
            }
        })
        # Only an enabled policy applies its session controls; off and report-only policies are shown but not counted.
        $on = @($withControls | Where-Object { $_.state -eq 'enabled' })
        $off = $withControls.Count - $on.Count
        $slim = @($withControls | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; state = $_.state; sessionControls = $_.sessionControls } })
        if ($on.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy sets a session control, so every session lasts as long as the defaults allow. $(Format-CAInvCount $off 'policy' 'policies') $(if ($off -eq 1) { 'sets' } else { 'set' }) one but $(if ($off -eq 1) { 'is' } else { 'are' }) off or report-only, so $(if ($off -eq 1) { 'it is' } else { 'they are' }) not counted." -Table $rows -Expected $expected -AffectedObjects $withControls -AffectedObjectType ConditionalAccess -Evidence $slim
        }
        $offText = if ($off -gt 0) { " $(Format-CAInvCount $off 'other policy' 'other policies') $(if ($off -eq 1) { 'sets' } else { 'set' }) one but $(if ($off -eq 1) { 'is' } else { 'are' }) off or report-only, so $(if ($off -eq 1) { 'it is' } else { 'they are' }) not counted." } else { '' }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $on.Count 'enabled policy' 'enabled policies') $(if ($on.Count -eq 1) { 'sets' } else { 'set' }) session controls, so $(if ($on.Count -eq 1) { 'it decides' } else { 'they decide' }) how long users stay signed in.$offText" -Table $rows -AffectedObjects $withControls -AffectedObjectType ConditionalAccess -Evidence $slim
    }
    catch { Complete-CAInvTest -Investigate -Summary "Session controls could not be read: $($_.Exception.Message)" }
}

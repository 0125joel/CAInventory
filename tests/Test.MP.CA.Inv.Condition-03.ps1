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
        if ($withControls.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No policy sets a session control, so every session lasts as long as the defaults allow.' -Expected 'Decide how long a session should last and set sign-in frequency or a persistent browser session in the policies that need it.'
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
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Session controls' = Get-SessionText $_ }
        })
        $on = @($withControls | Where-Object { $_.state -eq 'enabled' }).Count
        $slim = @($withControls | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName; state = $_.state; sessionControls = $_.sessionControls } })
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $withControls.Count 'policy' 'policies') set session controls, so they decide how long users stay signed in. $on of them $(if ($on -eq 1) { 'is' } else { 'are' }) on." -Table $rows -AffectedObjects $withControls -AffectedObjectType ConditionalAccess -Evidence $slim
    }
    catch { Complete-CAInvTest -Investigate -Summary "Session controls could not be read: $($_.Exception.Message)" }
}

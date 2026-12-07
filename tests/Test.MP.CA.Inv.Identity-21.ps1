function Test-MpCAInvIdentity21 {
    [MaesterTest(Id='MP.CA.Inv.Identity-21',Title='MFA for guests and external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/security/zero-trust/zero-trust-identity-device-access-policies-guest-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # Microsoft's Zero Trust guidance requires MFA for all six guest and external user types.
        $typeNames = [ordered]@{
            b2bCollaborationGuest  = 'B2B collaboration guest users'
            b2bCollaborationMember = 'B2B collaboration member users'
            b2bDirectConnectUser   = 'B2B direct connect users'
            internalGuest          = 'Local guest users'
            serviceProvider        = 'Service provider users'
            otherExternalUser      = 'Other external users'
        }
        # An authentication strength only applies to external users who sign in with a Microsoft Entra account.
        # B2B collaboration users can also sign in with a Microsoft account, Google, SAML/WS-Fed or an email one-time
        # passcode, and other external users do not sign in through Entra ID: those need 'Require MFA' or a block.
        $entraOnly = @('b2bDirectConnectUser', 'internalGuest', 'serviceProvider')
        # Types that can be limited to specific external tenants.
        $tenantScoped = @('b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'serviceProvider')
        $allRisk = @('none', 'low', 'medium', 'high')

        $full = @{}; $notes = @{}
        foreach ($type in $typeNames.Keys) { $full[$type] = [System.Collections.Generic.List[string]]::new(); $notes[$type] = [System.Collections.Generic.List[string]]::new() }
        $used = [System.Collections.Generic.List[object]]::new()

        foreach ($policy in $policies) {
            if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { continue }
            $blocks = Test-CAInvPolicyBlocks -Policy $policy
            $requiresMfa = Test-CAInvPolicyRequiresMfa -Policy $policy
            if (-not ($blocks -or $requiresMfa)) { continue }
            $strengthOnly = -not $blocks -and @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @()) -notcontains 'mfa'

            $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            if (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) -contains 'GuestsOrExternalUsers') { continue }
            $includeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
            $includeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all')
            $excludeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
            $excludeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind' -Default 'all')
            $everyone = $include -contains 'All' -or $include -contains 'GuestsOrExternalUsers'
            if (-not $everyone -and $includeTypes.Count -eq 0) { continue }

            # Conditions that apply the policy to only part of the sign-ins. Selecting every risk level, as the
            # Zero Trust policy does, does not narrow it.
            $why = [System.Collections.Generic.List[string]]::new()
            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            if ($apps -notcontains 'All' -or @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()).Count -gt 0) { $why.Add('not all resources') }
            $signInRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.signInRiskLevels' -Default @())
            $userRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.userRiskLevels' -Default @())
            if (($signInRisk.Count -gt 0 -and @($allRisk | Where-Object { $_ -notin $signInRisk }).Count -gt 0) -or
                ($userRisk.Count -gt 0 -and @($allRisk | Where-Object { $_ -notin $userRisk }).Count -gt 0)) { $why.Add('only at some risk levels') }
            if (@(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.includePlatforms' -Default @()) | Where-Object { $_ -ne 'all' }).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.excludePlatforms' -Default @()).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.excludeLocations' -Default @()).Count -gt 0 -or
                @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.includeLocations' -Default @()) | Where-Object { $_ -ne 'All' }).Count -gt 0 -or
                [bool](Get-CAInvProperty -InputObject $policy -Path 'conditions.devices.deviceFilter.rule' -Default '')) { $why.Add('limited by a platform, location or device condition') }
            if (-not (Test-CAInvPolicyModernClients -Policy $policy -IgnoreAuthenticationFlows)) { $why.Add('only some client apps, such as legacy clients') }
            if ([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.authenticationFlows.transferMethods' -Default '')) { $why.Add('only some authentication flows, such as device code flow') }

            $name = [string]$policy.displayName
            $touched = $false
            foreach ($type in $typeNames.Keys) {
                if (-not $everyone -and $type -notin $includeTypes) { continue }
                if ($type -in $excludeTypes -and $excludeKind -eq 'all') { continue }
                $touched = $true
                $gaps = [System.Collections.Generic.List[string]]::new()
                foreach ($reason in $why) { $gaps.Add($reason) }
                if (-not $everyone -and $includeKind -ne 'all' -and $type -in $tenantScoped) { $gaps.Add('only specific tenants') }
                if ($type -in $excludeTypes) { $gaps.Add('some tenants excluded') }
                if ($strengthOnly -and $type -notin $entraOnly) {
                    $gaps.Add($(if ($type -eq 'otherExternalUser') { 'authentication strength, which does not apply to users who do not sign in with Entra ID' } else { 'authentication strength only, which covers guests with an Entra account but not those who sign in with a Microsoft account, Google, SAML or an email one-time passcode' }))
                }
                if ($gaps.Count -eq 0) { $full[$type].Add($name) } else { $notes[$type].Add("$name ($($gaps -join '; '))") }
            }
            if ($touched) { $used.Add($policy) }
        }

        $rows = @($typeNames.Keys | ForEach-Object {
            $covered = $full[$_].Count -gt 0
            [pscustomobject]@{
                'Guest type'  = $typeNames[$_]
                Result        = $(if ($covered) { 'Covered' } else { 'Not covered' })
                'Covered by'  = $(if ($covered) { $full[$_] -join ', ' } elseif ($notes[$_].Count -gt 0) { 'Only partly: ' + ($notes[$_] -join ', ') } else { 'No policy' })
            }
        })
        $missing = @($typeNames.Keys | Where-Object { $full[$_].Count -eq 0 })
        $expected = 'Policies that are on require MFA (or block) for all six guest and external user types, on all resources, for all tenants and without a condition that narrows them, as in Microsoft''s Zero Trust policy "Require MFA always for guests and external users". An authentication strength counts only for the types that always sign in with Entra ID.'
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "Every guest and external user type has to do MFA on all resources, through $(Format-CAInvCount $used.Count 'policy' 'policies')." -Table $rows -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
        }
        $names = @($missing | ForEach-Object { $typeNames[$_] })
        $list = if ($names.Count -eq 1) { $names[0] } else { (@($names[0..($names.Count - 2)]) -join ', ') + ' and ' + $names[-1] }
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $missing.Count 'guest type') $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) not fully required to do MFA: $list. Those users can reach at least some resources without MFA." -Table $rows -Expected $expected -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest MFA coverage could not be assessed: $($_.Exception.Message)" }
}

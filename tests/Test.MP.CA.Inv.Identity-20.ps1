function Test-MpCAInvIdentity20 {
    [MaesterTest(Id='MP.CA.Inv.Identity-20',Title='Guests against a device-requiring CA policy with no trust or exclusion',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/b2b-fundamentals',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Learn: external users authenticate in their home tenant, so each one is counted through every route that reaches it.
        $external = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest', 'b2bCollaborationMember')
        if ($external.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No external users' -Summary 'Your tenant has no enabled external users (B2B collaboration guests or members), so this check does not apply.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $deviceClaims = @('compliantDevice', 'domainJoinedDevice')
        # A device policy is an enabled policy whose grant needs a managed device. Under OR, another control that satisfies the grant makes it not one.
        $devicePolicies = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $device = @($controls | Where-Object { $_ -in $deviceClaims })
            if ($device.Count -eq 0) { continue }
            $operator = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND')
            $strength = [bool](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            if ($operator -eq 'OR' -and ($strength -or $controls.Count -ne $device.Count)) { continue }
            [pscustomobject]@{ Policy = $policy; Claims = $device; Operator = $operator }
        })
        # Reach: the external users each device policy applies to. Unknown means a group or role could not be read,
        # or the policy is limited to specific external tenants.
        $groups = @{}
        $roleSets = @{}
        $reach = @(foreach ($entry in $devicePolicies) {
            $scope = ConvertTo-CAInvUserScope -Policy $entry.Policy -Groups $groups -Roles $roleSets
            $reached = [System.Collections.Generic.List[object]]::new()
            $unknownUsers = [System.Collections.Generic.List[object]]::new()
            foreach ($user in $external) {
                $result = Test-CAInvUserInScope -Scope $scope -UserId ([string]$user.id) -GuestType (Get-CAInvUserGuestType -User $user) -Groups $groups -Roles $roleSets
                if ($result.State -eq 'Covered') { $reached.Add($user) }
                elseif ($result.State -eq 'Unknown') { $unknownUsers.Add([pscustomobject]@{ User = $user; Reason = "$($result.Via) $($result.Id)" }) }
            }
            [pscustomobject]@{ Policy = $entry.Policy; Claims = $entry.Claims; Operator = $entry.Operator; Reached = @($reached); Unknown = @($unknownUsers); Trust = '' }
        })
        # Trust: a claim counts only for the field it names. Under AND every claim must be accepted, under OR one.
        function Test-DeviceClaimTrusted($Settings, $Claims, $Operator) {
            $flags = @($Claims | ForEach-Object {
                $field = if ($_ -eq 'compliantDevice') { 'isCompliantDeviceAccepted' } else { 'isHybridAzureADJoinedDeviceAccepted' }
                (Get-CAInvProperty -InputObject $Settings -Path "inboundTrust.$field" -Default $false) -eq $true
            })
            if ($Operator -eq 'OR') { return ($flags -contains $true) }
            -not ($flags -contains $false)
        }
        if (@($reach | Where-Object { $_.Reached.Count -gt 0 }).Count -gt 0) {
            $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
            $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
            if ($default.Count -ne 1) { throw 'Cross-tenant default trust unavailable.' }
            foreach ($row in @($reach | Where-Object { $_.Reached.Count -gt 0 })) {
                if (Test-DeviceClaimTrusted -Settings $default[0] -Claims $row.Claims -Operator $row.Operator) { $row.Trust = 'Default' }
                elseif (@($partners | Where-Object { Test-DeviceClaimTrusted -Settings $_ -Claims $row.Claims -Operator $row.Operator }).Count -gt 0) { $row.Trust = 'Partner' }
                else { $row.Trust = 'None' }
            }
        }
        $labels = @{ compliantDevice = 'compliant device'; domainJoinedDevice = 'hybrid joined device' }
        $trustLabels = @{ None = 'None'; Partner = 'Some partners'; Default = 'Default settings' }
        $rows = @(
            foreach ($row in @($reach | Where-Object { $_.Reached.Count -gt 0 })) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = $row.Reached.Count; Trust = $trustLabels[$row.Trust] }
            }
            foreach ($row in @($reach | Where-Object { $_.Unknown.Count -gt 0 })) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                $reasons = (@($row.Unknown | ForEach-Object { $_.Reason } | Sort-Object -Unique) -join ', ')
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = "$($row.Unknown.Count) not known: $reasons"; Trust = '' }
            }
        )
        $expected = 'External users are excluded from managed-device requirements, or their home tenants are trusted for compliant or hybrid joined devices in the cross-tenant access settings.'
        $none = @($reach | Where-Object { $_.Reached.Count -gt 0 -and $_.Trust -eq 'None' })
        $partnerOnly = @($reach | Where-Object { $_.Reached.Count -gt 0 -and $_.Trust -eq 'Partner' })
        $defaultOnly = @($reach | Where-Object { $_.Reached.Count -gt 0 -and $_.Trust -eq 'Default' })
        $unknownCount = @($reach | ForEach-Object { $_.Unknown } | ForEach-Object { [string]$_.User.id } | Select-Object -Unique).Count
        if ($none.Count -gt 0) {
            $unknownNote = if ($unknownCount -gt 0) { " For $(Format-CAInvCount $unknownCount 'external user') it is not known whether a managed-device policy applies, because a group or role could not be read or the policy is limited to specific external tenants." } else { '' }
            $noneRules = @($none | ForEach-Object { $_.Policy })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $none.Count 'enabled policy' 'enabled policies') $(if ($none.Count -eq 1) { 'requires' } else { 'require' }) a managed device from external users, and no partner or default setting accepts that device claim from their home tenant, so they cannot meet it.$unknownNote" -Table $rows -Expected $expected -AffectedObjects $noneRules -AffectedObjectType ConditionalAccess -Evidence $noneRules
        }
        if ($partnerOnly.Count -gt 0) {
            $partnerRules = @($partnerOnly | ForEach-Object { $_.Policy })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $partnerOnly.Count 'enabled policy' 'enabled policies') $(if ($partnerOnly.Count -eq 1) { 'requires' } else { 'require' }) a managed device from external users. Some partner organizations are trusted for this device claim, but that may not cover every external user's home tenant." -Table $rows -Expected $expected -AffectedObjects $partnerRules -AffectedObjectType ConditionalAccess -Evidence $partnerRules
        }
        if ($defaultOnly.Count -gt 0) {
            $defaultRules = @($defaultOnly | ForEach-Object { $_.Policy })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $defaultOnly.Count 'enabled policy' 'enabled policies') $(if ($defaultOnly.Count -eq 1) { 'requires' } else { 'require' }) a managed device from external users. No partner is trusted individually, but your default settings accept this device claim from other tenants. Confirm this works for each external user's home tenant." -Table $rows -Expected $expected -AffectedObjects $defaultRules -AffectedObjectType ConditionalAccess -Evidence $defaultRules
        }
        if ($unknownCount -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Guest scope not read' -Summary "For $(Format-CAInvCount $unknownCount 'external user') it is not known whether a managed-device policy applies, because a group or role could not be read or the policy is limited to specific external tenants." -Table $rows
        }
        Complete-CAInvTest -Passed $true -Summary "No enabled policy that requires a compliant or hybrid joined device applies to any of your $(Format-CAInvCount $external.Count 'external user')."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest device-policy exposure could not be assessed: $($_.Exception.Message)" }
}

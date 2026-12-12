function Test-MpCAInvIdentity23 {
    [MaesterTest(Id='MP.CA.Inv.Identity-23',Title='Authentication strength without SMS or voice for Entra-backed external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre=('T1078.004','T1111'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strength-external-users',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # These four types sign in with a Microsoft Entra account, so an authentication strength applies to them.
        # Identity-21 covers B2B collaboration guests and other external users, for whom only 'Require MFA' works.
        $types = @('b2bCollaborationMember', 'b2bDirectConnectUser', 'internalGuest', 'serviceProvider')
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0)

        # Per strength: does any combination still accept SMS or voice, and can an external user meet it with the
        # methods a resource tenant offers external users (Learn: text message, voice, Authenticator push and
        # software OATH; everything else only counts when done in the home tenant and MFA trust is on)?
        $resourceTenantModes = @('password', 'sms', 'voice', 'microsoftAuthenticatorPush', 'softwareOath')
        $strengthInfo = @{}
        foreach ($strength in $strengths) {
            $combinations = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @() | ForEach-Object { , @(([string]$_ -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) })
            if ($combinations.Count -eq 0) { continue }
            $strengthInfo[[string]$strength.id] = [pscustomobject]@{
                Name          = [string]$strength.displayName
                Phone         = @($combinations | Where-Object { $_ -contains 'sms' -or $_ -contains 'voice' }).Count -gt 0
                ResourceReach = @($combinations | Where-Object { @($_ | Where-Object { $_ -notin $resourceTenantModes }).Count -eq 0 }).Count -gt 0
            }
        }
        $phoneFreeIds = @($strengthInfo.Keys | Where-Object { -not $strengthInfo[$_].Phone })

        # Covered entries whose users depend on inbound MFA trust: direct connect always (Learn: MFA trust is
        # required for B2B direct connect), members only with a strength that no resource-tenant method meets.
        $needsTrust = [System.Collections.Generic.List[object]]::new()
        $entries = @(foreach ($entry in @(Get-CAInvGuestPolicyReach -Policies $policies -Types $types -IncludeTargeted)) {
            $policy = $entry.Policy
            if (-not (Test-CAInvPolicyBlocks -Policy $policy)) {
                # A policy with another control as an OR alternative never requires MFA, so it does not count.
                if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy)) { continue }
                $id = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
                $info = if ($id) { $strengthInfo[$id] } else { $null }
                $gap = if (-not $id) { 'Require multifactor authentication, which SMS and voice still satisfy' }
                    elseif (-not $info) { 'an authentication strength that could not be read' }
                    elseif ($info.Phone) { "authentication strength '$($info.Name)', which still accepts SMS or voice" }
                    else { $null }
                if ($gap) { $entry.Gaps = @($entry.Gaps) + $gap }
                elseif (@($entry.Gaps).Count -eq 0 -and -not $entry.Targeted -and ($entry.Type -eq 'b2bDirectConnectUser' -or ($entry.Type -eq 'b2bCollaborationMember' -and -not $info.ResourceReach))) {
                    $needsTrust.Add([pscustomobject]@{ Type = $entry.Type; Strength = $info.Name; HomeOnly = -not $info.ResourceReach })
                }
            }
            $entry
        })
        # Targeted policies only cover principals that another policy excludes, not a guest type.
        $coverage = Get-CAInvGuestMfaCoverage -Entries @($entries | Where-Object { -not $_.Targeted }) -Types $types

        # Without inbound MFA trust these users cannot meet the requirement and are blocked. That is not an MFA
        # gap, so it is a note and never fails the check.
        $notes = @{}
        if ($needsTrust.Count -gt 0) {
            $trust = try {
                $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)[0]
                $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
                $trusted = @($partners | Where-Object { (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true }).Count
                if ((Get-CAInvProperty -InputObject $default -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true) { $null }
                else { "MFA trust is off by default and on for $(Format-CAInvCount $trusted 'partner organization' 'partner organizations'), so users from tenants you do not trust are blocked." }
            }
            catch { 'Whether you trust MFA from other tenants could not be read; users from tenants you do not trust are blocked.' }
            if ($trust) {
                foreach ($type in @($needsTrust.Type | Select-Object -Unique)) {
                    $mine = @($needsTrust | Where-Object Type -eq $type)
                    $why = if ($type -eq 'b2bDirectConnectUser') { 'B2B direct connect users always do MFA in their home tenant.' }
                        else { "$((@($mine.Strength | Select-Object -Unique) | ForEach-Object { "'$_'" }) -join ', ') only $(if (@($mine.Strength | Select-Object -Unique).Count -eq 1) { 'accepts' } else { 'accept' }) methods done in the user's home tenant." }
                    $notes[$type] = "$why $trust"
                }
            }
        }

        $rows = Get-CAInvGuestCoverageRows -Coverage $coverage -Types $types -Notes $(if ($notes.Count -gt 0) { $notes } else { @{} })
        $used = $coverage.Used
        $missing = @($types | Where-Object { $coverage.Full[$_].Count -eq 0 })
        # Only the policies that cover a type fully; partly covering ones are in the table, not in the count.
        $covering = @($types | ForEach-Object { $coverage.Full[$_] } | Select-Object -Unique)
        $noteText = if ($notes.Count -gt 0) { " $(Format-CAInvGuestTypeList @($notes.Keys | Sort-Object { $types.IndexOf($_) })) may be blocked instead: see the note." } else { '' }
        $expected = 'Policies that are on require an authentication strength without SMS or voice (for example Phishing-resistant MFA, Passwordless MFA or a custom strength), or block, for B2B collaboration member, B2B direct connect, local guest and service provider users, on all resources, for all tenants and without a condition that narrows them. ''Require multifactor authentication'' and the built-in Multifactor authentication strength still accept SMS and voice.'
        if ($missing.Count -eq 0) {
            $exclusions = Get-CAInvGuestExclusionCoverage -Entries $entries -Types $types
            if ($exclusions.Verdict -ne 'Passed') {
                return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Not every B2B collaboration member, B2B direct connect, local guest and service provider user has to use an authentication strength without SMS or voice.' -AffectedObjects $used
            }
            $rows = Add-CAInvGuestExclusionColumn -Rows $rows -Exclusions $exclusions -Types $types
            return Complete-CAInvTest -Passed $true -Summary "B2B collaboration member, B2B direct connect, local guest and service provider users need an authentication strength without SMS or voice, or are blocked, on all resources, through $(Format-CAInvCount $covering.Count 'policy' 'policies').$noteText$($exclusions.Note)" -Table $rows -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
        }
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvGuestTypeList $missing) $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) not fully required to use an authentication strength without SMS or voice. Those users can reach at least some resources with SMS, voice or no MFA at all.$noteText" -Table $rows -Expected $expected -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
    }
    catch { Complete-CAInvTest -Investigate -Summary "External user authentication strength could not be assessed: $($_.Exception.Message)" }
}

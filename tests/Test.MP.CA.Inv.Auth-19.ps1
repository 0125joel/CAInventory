function Test-MpCAInvAuth19 {
    [MaesterTest(Id='MP.CA.Inv.Auth-19',Title='Phishing-resistant MFA enforced for administrators',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre=('T1078.004','T1111'),Control='cis-m365:5.2.2.5',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All'
    try {
        $roleConfig = Read-CAInvConfig -Name 'admin-roles'
        $roleIds = Get-CAInvProperty -InputObject $roleConfig -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
        $roleMap = [ordered]@{}
        foreach ($property in @($roleIds.PSObject.Properties)) { $roleMap[[string]$property.Value] = [string]$property.Name }
        if ($roleMap.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'Role list not read' -Summary 'The administrator roles in config/admin-roles.json could not be read.' -Fix 'Nothing to fix in your tenant: a file of the pack is missing or damaged. Install the pack again.' }

        # A mode counts as phishing-resistant only when every method that uses it has weight 5. Anything the map
        # does not know, such as 'password' or a mode added later, fails closed.
        $methods = @((Read-CAInvConfig -Name 'method-strength-map').methods.PSObject.Properties.Value)
        $strongModes = @($methods | Where-Object { $_.weight -eq 5 -and $_.modes } | ForEach-Object { $_.modes } | Sort-Object -Unique)
        $weakModes = @($methods | Where-Object { $_.weight -lt 5 -and $_.modes } | ForEach-Object { $_.modes })
        $strongModes = @($strongModes | Where-Object { $_ -notin $weakModes })

        $builtInPhishingResistant = '00000000-0000-0000-0000-000000000004'
        $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0)
        $strengthIds = @($builtInPhishingResistant) + @(foreach ($strength in $strengths) {
            $combinations = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @())
            if ($combinations.Count -eq 0) { continue }
            # A combination such as 'password,hardwareOath' lists every factor; one weak factor makes it phishable.
            $weak = @($combinations | Where-Object { @(([string]$_ -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -notin $strongModes }).Count -gt 0 })
            if ($weak.Count -eq 0) { [string]$strength.id }
        })

        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $requiring = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
                (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds) -and
                (Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @()).Count -eq 0
            })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter: every active holder of these roles must end up covered.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $expected = 'Every active holder of these roles is covered by a policy that is on, requires a phishing-resistant authentication strength for all resources, and has no condition that narrows it. Only emergency accounts and Directory Synchronization Accounts may be left out.'

        # Every policy that asks for a phishing-resistant strength, also as one of several options, with the reason it does not count.
        $near = @($policies | Where-Object {
                [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '') -in $strengthIds -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All'
            } | Sort-Object { [string]$_.displayName })
        $ready = [System.Collections.Generic.List[string]]::new()
        $policyRows = @(foreach ($policy in $near) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $reasons = @(
                    if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { $row.State.ToLowerInvariant() }
                    if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy -PhishingResistant -StrengthIds $strengthIds)) { 'another control is enough' }
                    if (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @()).Count -gt 0) { 'excludes resources' }
                    $labels = @(Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Label)
                    if ($labels.Count -gt 0) { "narrowed by $($labels -join ', ')" }
                    elseif (-not (Test-CAInvPolicyModernClients -Policy $policy)) { 'not for modern clients' }
                )
                if ($reasons.Count -eq 1 -and -not (Test-CAInvPolicyEnabled -Policy $policy)) { $ready.Add([string]$policy.displayName) }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($reasons.Count -eq 0) { 'Yes' } else { "No, $($reasons -join '; ')" }) }
            })
        $link = [ordered]@{ 'Require phishing-resistant MFA for administrators' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa' }
        $methodNote = 'An administrator without a passkey, Windows Hello for Business or a certificate is locked out. `MP.CA.Inv.Auth-12` shows who has none.'

        if ($qualifying.Count -eq 0) {
            # The gap is proven without the administrators. They are read only to show whom it is about.
            $facts = [ordered]@{}
            $coverage = $null
            try {
                $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
                if ($holders.Unread.Count -gt 0) { $facts['Not read'] = "The holders of $($holders.Unread -join ', ')." }
                if (@($holders.Users).Count -gt 0) { $coverage = Get-CAInvUserCoverage -Policies @() -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $facts['Not read'] = "The administrators: $($_.Exception.Message)"
            }
            $summary = if ($narrowed.Count -gt 0) { 'Phishing-resistant MFA is required for only part of the sign-ins.' } else { 'No policy that is on requires phishing-resistant MFA for administrators on all resources.' }
            if ($coverage -and $coverage.Uncovered.Count -gt 0) { $summary += " $(Format-CAInvCount $coverage.Uncovered.Count 'administrator') can sign in with a weaker method." }
            $notes = @($methodNote) + @(Get-CAInvCoverageWatchOut -Coverage $coverage)
            $settings = [ordered]@{
                'Users, include'   = "Directory roles: $(@($roleMap.Values | Sort-Object) -join ', ')"
                'Users, exclude'   = 'Emergency accounts'
                'Target resources' = 'All resources, without exclusions'
                'Conditions'       = 'None'
                'Grant'            = 'Require authentication strength: Phishing-resistant MFA'
            }
            # The roles are named when there is no table of administrators that shows them.
            $roleCheck = if ($coverage) { 'Check that it includes the roles in the table.' } else { "Check that it includes these roles: $(@($roleMap.Values | Sort-Object) -join ', ')." }
            $fix = if ($ready.Count -gt 0) {
                Format-CAInvFix -Goal "switch on a policy you already have: $(Format-CAInvFixName $ready)." -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                    $roleCheck
                    'Set it to **Report-only** if it is off, and use **Policy impact** to see which administrators would be stopped.'
                    'Set the policy to **On**.'
                ) -WatchOut $notes -Link $link
            }
            elseif ($narrowed.Count -gt 0) {
                Get-CAInvPolicyFix -Goal 'create a second policy that requires phishing-resistant MFA for administrators on every sign-in.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -WatchOut $notes -Link $link
            }
            else {
                Format-CAInvFix -Goal 'create a policy that requires phishing-resistant MFA for administrators.' -Steps @(
                    'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values below.'
                    'Leave the policy in **Report-only** and use **Policy impact** to see which administrators would be stopped.'
                    'Set the policy to **On**.'
                ) -Settings $settings -WatchOut $notes -Link $link
            }
            $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $near); administrators = @(if ($coverage) { $coverage.Evidence | Select-Object *, @{ Name = 'Roles'; Expression = { $holders.Roles[$_.Id] } } }) })
            return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $(if ($coverage) { $coverage.ShortRows }) -MaxRows 60 -Fact $facts -Expected $expected -AffectedObjects $near -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }

        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
        $facts = [ordered]@{}
        if ($holders.Unread.Count -gt 0) { $facts['Not read'] = "The holders of $($holders.Unread -join ', '), so it is not known whether they are covered." }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $near); administrators = @($coverage.Evidence | Select-Object *, @{ Name = 'Roles'; Expression = { $holders.Roles[$_.Id] } }) })
        $common = @{ PolicyTable = $policyRows; Table = $coverage.ShortRows; MaxRows = 60; Fact = $facts; Evidence = $evidence }
        if ($coverage.Verdict -eq 'Failed') {
            $fix = Format-CAInvFix -Goal 'bring the administrators in the table under a policy that already requires phishing-resistant MFA.' -Steps @(Get-CAInvCoverageStep -Coverage $coverage -Policies $qualifying -Permission $permission) -WatchOut (@($methodNote) + @(Get-CAInvCoverageWatchOut -Coverage $coverage -WithStep)) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Not every administrator needs phishing-resistant MFA. $($coverage.Count)" -Expected $expected -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Not measured: the holders of $(Format-CAInvCount $holders.Unread.Count 'administrator role') could not be read. $($coverage.Count)" -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($coverage.Verdict -ne 'Passed') {
            $summary = if ($coverage.Total -eq 0) { 'Nobody actively holds one of these administrator roles, so there is nobody to judge.' }
                else { "Not measured: for $(Format-CAInvCount ($coverage.Unknown.Count + $coverage.Uncovered.Count) 'administrator') the table says what is missing or could not be read. $($coverage.Count)" }
            return Complete-CAInvTest -Skipped -Summary $summary -Fix (Get-CAInvCoverageSkipFix -Coverage $coverage -Permission $permission) @common
        }
        Complete-CAInvTest -Passed $true -Summary "Every administrator needs phishing-resistant MFA for all resources. $($coverage.Count)" -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Phishing-resistant MFA for administrators could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies, authentication strengths and role list can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}

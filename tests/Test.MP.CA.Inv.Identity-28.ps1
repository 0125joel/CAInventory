function Test-MpCAInvIdentity28 {
    [MaesterTest(Id='MP.CA.Inv.Identity-28',Title='Own apps with a credential work only from known networks',Product='entra',Feature='conditional-access',Area='applications',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='High',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'Application.Read.All', 'Organization.Read.All'
    $now = [datetimeoffset]::UtcNow

    # A credential whose end date has passed is not valid. One without an end date counts, because it never expires.
    # Only the kind, the place and the end date leave this function: the secret text, the hint and the key never do.
    function Get-IdCredentials($Owner, [string]$Place) {
        $found = [System.Collections.Generic.List[object]]::new()
        foreach ($group in @(@{ Items = $Owner.passwordCredentials; Kind = 'Secret' }, @{ Items = $Owner.keyCredentials; Kind = 'Certificate' })) {
            foreach ($item in @($group.Items | Where-Object { $_ })) {
                $end = $item.endDateTime
                if ($end -and ([datetimeoffset]$end) -le $now) { continue }
                $found.Add([pscustomobject]@{ Kind = $group.Kind; Place = $Place; End = $end })
            }
        }
        @($found)
    }
    function Get-IdEndText($Credentials) {
        if (@($Credentials | Where-Object { -not $_.End }).Count -gt 0) { return 'No end date' }
        $latest = @($Credentials | ForEach-Object { [datetimeoffset]$_.End } | Sort-Object)[-1]
        $latest.ToString('yyyy-MM-dd')
    }
    function Get-IdLocationType($Location) {
        switch -Wildcard ([string](Get-CAInvProperty $Location '@odata.type' '')) {
            '*ipNamedLocation' { 'IP ranges' }
            '*countryNamedLocation' { 'Countries' }
            '*compliantNetworkNamedLocation' { 'Compliant network' }
            default { 'Other' }
        }
    }
    # A policy that lists a location in its exclusions: Known (IP ranges or all trusted), Not known (countries, other types)
    # or Unknown (an id that is not in the list, or the list could not be read).
    function Get-IdExcludedKind([string]$Id) {
        if ($Id -eq 'AllTrusted') { return 'Known' }
        if (-not $locationById.ContainsKey($Id)) { return 'Unknown' }
        if ((Get-IdLocationType $locationById[$Id]) -eq 'IP ranges') { 'Known' } else { 'Not known' }
    }
    function Get-IdLocationLabel([string]$Id) {
        if ($Id -eq 'All') { return 'all locations' }
        if ($Id -eq 'AllTrusted') { return 'all trusted locations' }
        if (-not $locationById.ContainsKey($Id)) { return 'a location not in the list' }
        "$($locationById[$Id].displayName) ($(Get-IdLocationType $locationById[$Id]))"
    }
    # The How to fix text for open apps: the steps for a policy with the IP ranges of the apps that matter.
    function Get-IdOpenFix($Open) {
        $names = @($Open | ForEach-Object { $_.Name })
        $appIds = @($Open | Select-Object -First 3 | ForEach-Object { "``$($_.AppId)``" }) -join ', '
        Format-CAInvFix -Goal 'limit the apps that matter to the networks they sign in from.' -Steps @(
            "Choose the apps that matter most, among $(Format-CAInvFixName $names), and find the addresses they sign in from under **Entra ID** > **Monitoring & health** > **Sign-in logs** > **Service principal sign-ins**."
            'Create a named location under **Entra ID** > **Conditional Access** > **Named locations** with the IP ranges of those addresses.'
            'Create a policy under **Entra ID** > **Conditional Access** > **Policies** > **New policy** with the values in the table.'
            'Leave the policy in **Report-only** and check the service principal sign-ins it would block. Then set it to **On**.'
            "Accept the other apps in ``CAInventory.AcceptedFindings`` with ``MP.CA.Inv.Identity-28|<app id>=yyyy-MM-dd`` (app ids: $appIds), valid for 365 days."
        ) -Settings ([ordered]@{
                'Workload identities' = 'the apps that you chose'
                'Target resources' = 'All resources'
                'Conditions > Network' = 'Include any location, exclude the named location with the IP ranges of the apps'
                'Grant' = 'Block access'
            }) -WatchOut 'An app that signs in from another address stops working when the policy is on, so check the service principal sign-ins in Report-only first.' -Link ([ordered]@{
                'Workload identities' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity'
                'Secure app identities' = 'https://learn.microsoft.com/en-us/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities'
            })
    }
    function Get-IdClientApps($Policy) { Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientApplications' -Default $null }
    # A policy for service principals names them, or uses a filter on them.
    function Test-IdServicePolicy($Policy) {
        $clients = Get-IdClientApps $Policy
        @(Get-CAInvScopeValue -Users $clients -Name 'includeServicePrincipals' | Where-Object { $_ -ne 'None' }).Count -gt 0 -or
            [bool](Get-CAInvPolicyFilterText -Filter (Get-CAInvProperty -InputObject $clients -Path 'servicePrincipalFilter' -Default $null))
    }

    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $servicePrincipals = @(Read-CAInvGraph -Uri 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,signInAudience,appOwnerOrganizationId,passwordCredentials,keyCredentials' -ApiVersion v1.0)
        $applications = @(Read-CAInvGraph -Uri 'applications?$select=id,appId,passwordCredentials,keyCredentials' -ApiVersion v1.0)
        # As in Identity-29: an app of this tenant has this tenant as its owner. Without the id, no app can be told apart.
        $tenantId = [string](@(Read-CAInvGraph -Uri 'organization?$select=id')[0].id)
        if (-not $tenantId) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'The tenant id could not be read, so it is not known which apps belong to this tenant.' -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All')
        }

        # The named locations decide which exclusions are known networks. A list that could not be read makes every
        # exclusion of a named location undecided, so the reason is kept for the facts.
        $locations = @()
        $locationError = ''
        try { $locations = @(Read-CAInvGraph 'identity/conditionalAccess/namedLocations') }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $locationError = [string]$_.Exception.Message
        }
        $locationById = @{}
        foreach ($location in $locations) { if ($location.id) { $locationById[[string]$location.id] = $location } }

        # Each policy for service principals: its state, its locations and whether it counts.
        # A policy counts when it is on, blocks, applies to all resources with no app left out, is not only a step-up,
        # narrows nothing but its locations, and includes all locations except known networks.
        $policyRows = [System.Collections.Generic.List[object]]::new()
        $counting = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in @($policies | Where-Object { Test-IdServicePolicy $_ })) {
            $clients = Get-IdClientApps $policy
            $reasons = [System.Collections.Generic.List[string]]::new()
            $unknownParts = [System.Collections.Generic.List[string]]::new()
            $stateText = (Get-CAInvPolicyRow -Policy $policy).State
            # Report-only and off policies enforce nothing (Test-CAInvPolicyEnabled).
            if (-not (Test-CAInvPolicyEnabled $policy)) { $reasons.Add($stateText.ToLower()) }
            if (-not (Test-CAInvPolicyBlocks $policy)) { $reasons.Add('does not block') }
            $target = Get-CAInvPolicyTarget -Policy $policy
            if (Test-CAInvPolicyOnlyStepUp $policy) { $reasons.Add('applies only to an authentication context') }
            elseif (-not $target.All) { $reasons.Add('not all resources') }
            elseif ($target.LeavesOut) { $reasons.Add('leaves out an app') }
            # Locations are judged below, so they are not named as narrowing here.
            $narrowed = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow 'Locations' | ForEach-Object { $_.Label })
            if ($narrowed.Count -gt 0) { $reasons.Add("narrowed by $($narrowed -join ', ')") }

            $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.includeLocations' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $exclude = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.excludeLocations' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $locationText = 'Any location'
            if ($include.Count -gt 0 -or $exclude.Count -gt 0) {
                $allIncluded = $include.Count -eq 1 -and $include[0] -eq 'All'
                # Only chosen locations, or none included at all, is not a rule for every network.
                if (-not $allIncluded) { $reasons.Add('only chosen locations are included') }
                $includeText = if ($include.Count -eq 0) { 'no location' } else { (@($include | ForEach-Object { Get-IdLocationLabel $_ })) -join ', ' }
                $excludeText = @($exclude | ForEach-Object { Get-IdLocationLabel $_ })
                $locationText = $includeText + $(if ($excludeText.Count -gt 0) { ', except ' + ($excludeText -join ', ') } else { '' })
                if ($allIncluded) {
                    foreach ($id in $exclude) {
                        switch (Get-IdExcludedKind $id) {
                            'Not known' { $reasons.Add("excludes $(Get-IdLocationLabel $id)") }
                            'Unknown' { $unknownParts.Add('a location that is not in the list') }
                        }
                    }
                }
            }

            $filtered = [bool](Get-CAInvPolicyFilterText -Filter (Get-CAInvProperty -InputObject $clients -Path 'servicePrincipalFilter' -Default $null))
            if ($reasons.Count -gt 0) { $counted = 'No, ' + ($reasons -join '; ') }
            elseif ($filtered -or $unknownParts.Count -gt 0) {
                $dependsOn = @(if ($filtered) { 'the apps its filter matches' }) + @($unknownParts)
                $counted = 'Depends on ' + ($dependsOn -join ' and ')
            }
            else { $counted = 'Yes' }
            $policyRows.Add([pscustomobject]@{ Policy = [string]$policy.displayName; State = $stateText; Locations = $locationText; Counted = $counted })
            if ($reasons.Count -eq 0) {
                $counting.Add([pscustomobject]@{ Clients = $clients; Filter = $filtered; DependsLocation = ($unknownParts.Count -gt 0) })
            }
        }

        # The apps of this tenant with a valid secret or certificate, on the service principal or on its application (matched by app id).
        $applicationByAppId = @{}
        foreach ($application in $applications) { if ($application.appId) { $applicationByAppId[[string]$application.appId] = $application } }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-28'
        $judged = [System.Collections.Generic.List[object]]::new()
        $otherAudience = 0
        foreach ($sp in $servicePrincipals) {
            if ([string]$sp.servicePrincipalType -ne 'Application' -or -not $sp.accountEnabled -or [string]$sp.appOwnerOrganizationId -ne $tenantId) { continue }
            $application = $applicationByAppId[[string]$sp.appId]
            $credentials = @(Get-IdCredentials $sp 'Service principal') + @(if ($application) { Get-IdCredentials $application 'App' })
            if ($credentials.Count -eq 0) { continue }
            # Conditional Access covers only single-tenant apps (Learn). An app without an audience stays undecided when no policy covers it.
            $audience = [string](Get-CAInvProperty -InputObject $sp -Path 'signInAudience' -Default '')
            if ($audience -and $audience -ne 'AzureADMyOrg') { $otherAudience++; continue }
            $judged.Add([pscustomobject]@{
                Id = [string]$sp.id
                AppId = [string]$sp.appId
                Name = [string]$sp.displayName
                Credentials = $credentials
                Accepted = $accepted.Names.Contains([string]$sp.appId)
                Covered = $false
                Maybe = -not $audience
                NoAudience = -not $audience
                Status = ''
            })
        }

        # An app is covered when a counting policy holds it. A filter cannot be matched here, so a policy with a filter
        # leaves the app undecided, unless the app is excluded by it. A location that is not known leaves it undecided too.
        foreach ($app in $judged) {
            foreach ($entry in $counting) {
                if ($entry.Filter) {
                    if ($app.Id -in @(Get-CAInvScopeValue -Users $entry.Clients -Name 'excludeServicePrincipals')) { continue }
                    $app.Maybe = $true
                    continue
                }
                $answer = Test-CAInvWorkloadCovered -Other $entry.Clients -Policy ([pscustomobject]@{ includeServicePrincipals = @($app.Id) })
                if ($answer -eq 'Yes' -and -not $entry.DependsLocation) { $app.Covered = $true }
                elseif ($answer -eq 'Yes' -or $answer -eq 'Unknown') { $app.Maybe = $true }
            }
            $app.Status = if ($app.Covered) { 'Covered' } elseif ($app.Accepted) { 'Accepted' } elseif ($app.Maybe) { 'Undecided' } else { 'Open' }
        }

        $covered = @($judged | Where-Object { $_.Status -eq 'Covered' }).Count
        $acceptedCount = @($judged | Where-Object { $_.Status -eq 'Accepted' }).Count
        $undecided = @($judged | Where-Object { $_.Status -eq 'Undecided' }).Count
        $open = @($judged | Where-Object { $_.Status -eq 'Open' })
        $notDone = $open.Count + $undecided
        $total = $judged.Count

        # Open apps first, then undecided, accepted and covered.
        $order = @{ Open = 0; Undecided = 1; Accepted = 2; Covered = 3 }
        $rows = @($judged | Sort-Object @{ Expression = { $order[$_.Status] } }, Name | ForEach-Object {
                $app = $_
                $kinds = @('Secret', 'Certificate') | Where-Object { $_ -in $app.Credentials.Kind }
                $places = @('App', 'Service principal') | Where-Object { $_ -in $app.Credentials.Place }
                [pscustomobject]@{
                    App = $app.Name
                    'App id' = $app.AppId
                    Credential = (@($kinds) -join ', ')
                    Where = (@($places) -join ', ')
                    Ends = Get-IdEndText $app.Credentials
                    Result = $app.Status
                }
            })
        $facts = [ordered]@{}
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        if ($locationError) { $facts['Named locations'] = "The named locations could not be read, so an exclusion that is not known here is undecided: $locationError" }
        if ($otherAudience -gt 0) { $facts['Not judged'] = "$(Format-CAInvCount $otherAudience 'own app') with a credential and another sign-in audience $(if ($otherAudience -eq 1) { 'is' } else { 'are' }) not judged: these policies cover only single-tenant apps." }
        $facts['Read'] = "$(Format-CAInvCount $total 'app') with a valid secret or certificate, out of $(Format-CAInvCount $servicePrincipals.Count 'service principal')."
        $evidence = @([pscustomobject]@{
                policies = @(Get-CAInvPolicyEvidence @($policies | Where-Object { Test-IdServicePolicy $_ }))
                namedLocations = @($locations)
                apps = @($judged | ForEach-Object {
                        [pscustomobject]@{
                            displayName = $_.Name
                            appId = $_.AppId
                            servicePrincipalId = $_.Id
                            status = $_.Status
                            credentials = @($_.Credentials | ForEach-Object { [pscustomobject]@{ kind = $_.Kind; place = $_.Place; endDate = $(if ($_.End) { ([datetimeoffset]$_.End).ToString('yyyy-MM-dd') } else { $null }) } })
                        }
                    })
            })
        $common = @{ Table = $rows; PolicyTable = @($policyRows); Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($total -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No enabled app of this tenant has a valid secret or certificate, so there is none to limit.' -Expected 'Each enabled app of this tenant with a valid secret or certificate is limited to known networks, or accepted in CAInventory.AcceptedFindings.' -Fix 'Nothing to fix.' @common
        }
        if ($notDone -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $total 'app') with a valid secret or certificate $(if ($total -eq 1) { 'is' } else { 'are' }) limited to known networks or accepted in CAInventory.AcceptedFindings." -Expected 'Each enabled app of this tenant with a valid secret or certificate is limited to known networks, or accepted in CAInventory.AcceptedFindings.' -Fix 'Nothing to fix.' @common
        }
        if ($covered -eq 0 -and $acceptedCount -eq 0 -and $undecided -eq 0) {
            $fix = Get-IdOpenFix -Open $open
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $total 'app') with a valid secret or certificate $(if ($total -eq 1) { 'is' } else { 'are' }) not limited to known networks and not accepted in CAInventory.AcceptedFindings." -Expected 'Each enabled app of this tenant with a valid secret or certificate is limited to known networks, or accepted in CAInventory.AcceptedFindings.' -Fix $fix @common
        }
        if ($open.Count -gt 0) { $fix = Get-IdOpenFix -Open $open }
        else {
            $dependsFilter = @($counting | Where-Object { $_.Filter }).Count -gt 0
            $dependsLocation = @($counting | Where-Object { $_.DependsLocation }).Count -gt 0
            $steps = @(
                'Open the policy table: a policy marked **Depends on** names the part that this check cannot read.'
                if ($dependsFilter) { 'For a filter, open the policy under **Entra ID** > **Conditional Access** > **Policies** and check which service principals it matches.' }
                if ($dependsLocation) { 'For a location that is not in the list, check under **Entra ID** > **Conditional Access** > **Named locations** that it still exists.' }
                if (@($judged | Where-Object { $_.Status -eq 'Undecided' -and $_.NoAudience }).Count -gt 0) { 'For an app without a sign-in audience, check its supported account types under **Entra ID** > **App registrations**.' }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'check what the policies that depend on something unknown really cover.' -Steps $steps
        }
        $said = @(
            if ($open.Count -gt 0) { "$($open.Count) of $total apps with a secret or certificate can sign in from any network. Decide which ones matter." }
            if ($undecided -gt 0) { "For $undecided of $total apps with a secret or certificate it is not known whether a policy limits them to known networks." }
        ) -join ' '
        Complete-CAInvTest -Investigate -Undecided:($open.Count -eq 0) -Summary $said -Expected 'Each enabled app of this tenant with a valid secret or certificate is limited to known networks, or accepted in CAInventory.AcceptedFindings.' -Fix $fix @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether own apps with a secret or certificate are limited to known networks could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}

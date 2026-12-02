function Get-CAInvPrivilegedAccess {
    <#
    .SYNOPSIS
        Domain 6.13 — Directory roles and privileged access.
    .DESCRIPTION
        Reads active role assignments via roleManagement/directory/roleAssignmentScheduleInstances
        (not the barer roleAssignments endpoint) and resolves the Global Administrator role.
        Objectively flags the number of permanent Global Administrators.

        'Permanent' here specifically means: assignmentType = 'Assigned' AND no endDateTime — i.e.
        a fixed assignment, not a temporary PIM activation. A user who just activated their
        eligible GA role (assignmentType = 'Activated') also shows up in this endpoint while the
        activation is active, but does NOT count as permanent: that would undermine the whole point
        of PIM eligibility. The old roleAssignments endpoint doesn't make
        that distinction, all active assignments look identical there). Confirmed via Microsoft
        Learn (unifiedRoleAssignmentScheduleInstance): assignmentType is 'Assigned' or 'Activated',
        endDateTime is null for a non-expiring assignment.

        Keeps the privileged principals in the context object so the integrity check 'excluded
        group contains privileged users' can cross against it — this now also
        covers principals who are only privileged via an active PIM activation, which is more
        complete than before.
        PIM eligibility is read along where available; a missing PIM license leads to a
        'Not assessed' on the eligibility part, not to a hard failure.

        The accessReviews/definitions call (Identity-12) passes -Heartbeat (10-09-2026): a
        live-tenant run observed a 429 retry on this exact endpoint where the second attempt took
        over two minutes despite Retry-After only asking for 5s — the same silent-wait risk that
        -Heartbeat already addresses for Get-CAInvSignInData, on a different endpoint this time.
        roleAssignmentScheduleInstances and roleEligibilityScheduleInstances (both -MaxPages 100,
        both in this same function, both ahead of the accessReviews call in execution order) got
        -Heartbeat too, same day: no incident on either one yet, but the same shape of risk
        (paginated, could grow large on a bigger tenant) sitting right next to a call that already
        misbehaved once. See Invoke-CAInvWithHeartbeat for why it's opt-in per call rather than
        Invoke-CAInvGraph's default.
    #>
    [CmdletBinding()]
    param()

    $domain = '6.13'
    $src    = 'GET /roleManagement/directory/roleAssignmentScheduleInstances'

    $roleDefMap = @{}
    $rdResp = Invoke-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion 'v1.0'
    if (-not $rdResp.Failed) {
        foreach ($rd in @($rdResp.Value)) { $roleDefMap[$rd.id] = $rd }
    }

    $resp = Invoke-CAInvGraphOrNotAssessed -Uri 'roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal' -ApiVersion 'v1.0' -MaxPages 100 -Heartbeat `
        -Domain $domain -CheckId 'Identity-09' -ObjectType 'DirectoryRole' -Property 'roleAssignmentScheduleInstances' `
        -GraphSource $src -NotAssessedReasonPrefix ('Could not read role assignments')
    if ($resp.Failed) { return }

    $assignments = @($resp.Value)
    $raw = Write-CAInvRaw -Domain $domain -Endpoint 'roleAssignmentScheduleInstances' -Data $assignments

    $privileged = foreach ($a in $assignments) {
        $rdId = Get-CAInvProp $a 'roleDefinitionId'
        $rd = if ($rdId) { $roleDefMap[$rdId] } else { $null }
        $principal = Get-CAInvProp $a 'principal'
        [PSCustomObject]@{
            principalId    = Get-CAInvProp $principal 'id'
            principalType  = Get-CAInvProp $principal '@odata.type'
            principalName  = Get-CAInvProp $principal 'displayName'
            roleName       = if ($rd) { $rd.displayName } else { $rdId }
            roleTemplate   = if ($rd) { $rd.templateId } else { $null }
            assignmentType = Get-CAInvProp $a 'assignmentType'
            endDateTime    = Get-CAInvProp $a 'endDateTime'
        }
    }
    Add-CAInvContextData -Context $script:CAInvContext -Name 'PrivilegedPrincipals' -Value @($privileged)

    $gaAllUsers = @(Get-CAInvGlobalAdminPrincipal -Principal $privileged -UsersOnly)
    $gaUsers = @($gaAllUsers | Where-Object { Test-CAInvPermanentAssignment $_ })
    $gaActivated = @($gaAllUsers | Where-Object { (Get-CAInvProp $_ 'assignmentType' '') -eq 'Activated' })

    $status = if ($gaUsers.Count -ge 1 -and $gaUsers.Count -le 4) { 'Ready' } else { 'Review required' }
    $gaRec = if ($gaUsers.Count -eq 0) {
        'No permanent Global Admins (possibly entirely via PIM eligibility). Verify that break-glass accounts do have permanent GA.'
    } elseif ($gaUsers.Count -gt 5) {
        'Many permanent Global Administrators; Microsoft recommends fewer than five. Reduce the number and consider PIM eligibility.'
    } elseif ($gaUsers.Count -eq 5) {
        'Exactly five permanent Global Administrators; Microsoft recommends fewer than five and itself shows an alert card on the Entra overview page from five onward. How many of these are day-to-day admins versus emergency accounts is covered by Identity-19, which actually subtracts the confirmed emergency accounts.'
    } else {
        'Number of permanent Global Administrators within the recommended range (fewer than five).'
    }

    if ($gaActivated.Count -gt 0) {
        $gaRec += ' In addition, {0} user(s) temporarily active as GA via a PIM activation (not counted as permanent, as intended).' -f @($gaActivated.Count)
    }
    New-CAInvRecord -Domain $domain -CheckId 'Identity-09' -ObjectType 'DirectoryRole' `
        -ObjectName 'Global Administrator' -Property 'permanentGlobalAdminCount' `
        -ObservedValue $gaUsers.Count -Status $status `
        -GraphSource $src -ManualReview:($status -eq 'Review required') `
        -Recommendation $gaRec `
        -RawPath $raw | Out-Null

    $eligResp = Invoke-CAInvGraph -Uri 'roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal' -ApiVersion 'v1.0' -MaxPages 100 -Heartbeat
    if ($eligResp.Failed) {
        New-CAInvRecord -Domain $domain -CheckId 'Identity-09' -ObjectType 'DirectoryRole' `
            -Property 'eligibleAssignments (PIM)' -Status 'Not assessed' `
            -NotAssessedReason ('PIM eligibility not readable (possibly no P2): {0}' -f @($eligResp.ErrorMessage)) `
            -GraphSource 'GET /roleManagement/directory/roleEligibilityScheduleInstances' `
            -LicenseRequirement 'Entra ID P2' | Out-Null
    }
    else {
        $elig = @($eligResp.Value)
        Write-CAInvRaw -Domain $domain -Endpoint 'roleEligibilityScheduleInstances' -Data $elig | Out-Null

        $eligPrincipals = foreach ($e in $elig) {
            $rdId = Get-CAInvProp $e 'roleDefinitionId'
            $rd = if ($rdId) { $roleDefMap[$rdId] } else { $null }
            $principal = Get-CAInvProp $e 'principal'

            [PSCustomObject]@{
                principalId = Get-CAInvProp $principal 'id'
                principalType = Get-CAInvProp $principal '@odata.type'
                principalName = Get-CAInvProp $principal 'displayName'
                roleName = if ($rd) { $rd.displayName } else { $rdId }
                roleTemplate = if ($rd) { $rd.templateId } else { $null }
                assignmentType = 'Eligible'
                endDateTime = Get-CAInvProp $e 'endDateTime'
            }
        }
        $combined = @($privileged) + @($eligPrincipals)
        $script:CAInvContext.PrivilegedPrincipals = $combined
        New-CAInvRecord -Domain $domain -CheckId 'Identity-09' -ObjectType 'DirectoryRole' `
            -Property 'eligibleAssignmentCount' -ObservedValue $elig.Count -Status 'Ready' `
            -GraphSource 'GET /roleManagement/directory/roleEligibilityScheduleInstances' -LicenseRequirement 'Entra ID P2' | Out-Null
    }

    if (Test-CAInvLicensePrecondition -CheckId 'Identity-11' -Domain $domain `
            -ObjectType 'Policy' -Property 'roleActivationPolicy' `
            -GraphSource 'GET /policies/roleManagementPolicies' `
            -Consequence ('Without PIM, there is no role activation policy to assess.')) {
        # Role management policies are per role. Read the policy of each role Microsoft names for
        # phishing-resistant MFA (config/admin-roles.json), falling back to Global Administrator.
        # Rule ids follow Maester's reads (policy assignment per role, expand policy rules).
        $recommendedNames = @(Get-CAInvProp $script:CAInvContext 'Config.AdminRoles.phishingResistantRecommended' @())
        $targetRoles = @($roleDefMap.Values | Where-Object { $recommendedNames -contains $_.displayName } |
                ForEach-Object { [PSCustomObject]@{ Id = [string]$_.id; Name = [string]$_.displayName } })
        if ($targetRoles.Count -eq 0) {
            $targetRoles = @([PSCustomObject]@{
                    Id   = (Get-CAInvRoleTemplateId -Name 'globalAdministrator' -Fallback '62e90394-69f5-4237-9190-012177145e10')
                    Name = 'Global Administrator'
                })
        }

        $noMfa = [System.Collections.Generic.List[string]]::new()
        $ctxOnly = [System.Collections.Generic.List[string]]::new()
        $noJustification = [System.Collections.Generic.List[string]]::new()
        $unreadable = [System.Collections.Generic.List[string]]::new()
        $firstError = $null
        $readable = 0
        # One call for all directory-role policy assignments instead of one per role.
        $pr = Invoke-CAInvGraph -Uri "policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&`$expand=policy(`$expand=rules)" -ApiVersion 'v1.0' -MaxPages 100
        $assignmentByRole = @{}
        if (-not $pr.Failed) {
            foreach ($a in @($pr.Value)) { $assignmentByRole[[string](Get-CAInvProp $a 'roleDefinitionId' '')] = $a }
        }
        if ($pr.Failed) { $firstError = @($pr.ErrorMessage) }
        foreach ($tr in $targetRoles) {
            $assignment = $assignmentByRole[$tr.Id]
            $rules = @(Get-CAInvProp $assignment 'policy.rules' @())
            if ($rules.Count -eq 0) {
                [void]$unreadable.Add($tr.Name)
                continue
            }
            $readable++
            $enablement = $rules | Where-Object { (Get-CAInvProp $_ 'id' '') -eq 'Enablement_EndUser_Assignment' } | Select-Object -First 1
            $authCtx = $rules | Where-Object { (Get-CAInvProp $_ 'id' '') -eq 'AuthenticationContext_EndUser_Assignment' } | Select-Object -First 1
            $enabledRules = @(Get-CAInvProp $enablement 'enabledRules' @())
            $hasMfa = $enabledRules -contains 'MultiFactorAuthentication'
            $hasCtx = ((Get-CAInvProp $authCtx 'isEnabled' $false) -eq $true)
            if (-not $hasMfa -and -not $hasCtx) { [void]$noMfa.Add($tr.Name) }
            elseif (-not $hasMfa) { [void]$ctxOnly.Add($tr.Name) }
            if ($enabledRules -notcontains 'Justification') { [void]$noJustification.Add($tr.Name) }
        }

        if ($readable -eq 0) {
            New-CAInvRecord -Domain $domain -CheckId 'Identity-11' -ObjectType 'Policy' `
                -Property 'roleActivationPolicy' -Status 'Not assessed' `
                -NotAssessedReason ('Could not read the role management policy of any of the {0} role(s) checked: {1}. May require Entra ID P2.' -f @($targetRoles.Count, ($firstError -join '; '))) `
                -GraphSource 'GET /policies/roleManagementPolicyAssignments' | Out-Null
        }
        else {
            $id11Status = if ($noMfa.Count -gt 0) { 'Gap' }
            elseif ($ctxOnly.Count -gt 0 -or $noJustification.Count -gt 0 -or $unreadable.Count -gt 0) { 'Review required' }
            else { 'Ready' }
            $observed = "{0} of {1} role(s) read. No MFA or authentication context on activation: {2}. Authentication context instead of MFA: {3}. No justification required: {4}. Not readable: {5}." -f @(
                $readable, $targetRoles.Count,
                $(if ($noMfa.Count) { $noMfa -join ', ' } else { 'none' }),
                $(if ($ctxOnly.Count) { $ctxOnly -join ', ' } else { 'none' }),
                $(if ($noJustification.Count) { $noJustification -join ', ' } else { 'none' }),
                $(if ($unreadable.Count) { $unreadable -join ', ' } else { 'none' }))
            $id11Recommendation = if ($noMfa.Count -gt 0) {
                'Require MFA (or an authentication context) on PIM activation for the roles listed; without it, a compromised account can activate a privileged role without extra verification.'
            }
            elseif ($ctxOnly.Count -gt 0) {
                'These roles use an authentication context on activation instead of the MFA requirement. Confirm that a Conditional Access policy targets that context and requires the strength you intend (see Foundation-15).'
            }
            elseif ($noJustification.Count -gt 0) {
                'Require a justification on PIM activation for the roles listed; without it there is no trail of why a privileged role was activated.'
            }
            elseif ($unreadable.Count -gt 0) {
                'Some role policies could not be read; the result covers only the roles that were.'
            }
            else { $null }
            New-CAInvRecord -Domain $domain -CheckId 'Identity-11' -ObjectType 'Policy' `
                -Property 'roleActivationRequirements' -ObservedValue $observed `
                -Status $id11Status -ManualReview:($id11Status -eq 'Review required') `
                -GraphSource 'GET /policies/roleManagementPolicyAssignments' `
                -Recommendation $id11Recommendation | Out-Null
        }
    }

    if (Test-CAInvLicensePrecondition -CheckId 'Identity-12' -Domain $domain `
            -ObjectType 'AccessReview' -Property 'privilegedRoleAccessReviews' `
            -GraphSource 'GET /identityGovernance/accessReviews/definitions' `
            -Consequence ('Without this license, a tenant cannot set up access reviews.')) {
        $arResp = Invoke-CAInvGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion 'v1.0' -Heartbeat
        if ($arResp.Failed) {
            New-CAInvRecord -Domain $domain -CheckId 'Identity-12' -ObjectType 'AccessReview' `
                -Property 'privilegedRoleAccessReviews' -Status 'Not assessed' `
                -NotAssessedReason ('Could not read access review definitions: {0}. May require Entra ID Governance/P2.' -f @($arResp.ErrorMessage)) `
                -GraphSource 'GET /identityGovernance/accessReviews/definitions' | Out-Null
        }
        else {
            $arRaw = Write-CAInvRaw -Domain $domain -Endpoint 'accessReviewDefinitions' -Data $arResp.Value

            $roleReviews = @($arResp.Value | Where-Object {
                $scope = Get-CAInvProp $_ 'scope'
                $queries = @(Get-CAInvProp $scope 'query' '') + @(@(Get-CAInvProp $scope 'resourceScopes' @()) | ForEach-Object { Get-CAInvProp $_ 'query' '' })
                @($queries | Where-Object { $_ -match '/roleManagement/directory/' }).Count -gt 0
            })
            New-CAInvRecord -Domain $domain -CheckId 'Identity-12' -ObjectType 'AccessReview' `
                -Property 'privilegedRoleAccessReviews' -ObservedValue "$($roleReviews.Count) access review definition(s) targeting role assignments (of $(@($arResp.Value).Count) total)" `
                -Status ($(if ($roleReviews.Count -gt 0) { 'Ready' } else { 'Gap' })) `
                -GraphSource 'GET /identityGovernance/accessReviews/definitions' -RawPath $arRaw `
                -Recommendation ($(if ($roleReviews.Count -eq 0) { 'Set up a periodic access review for privileged role assignments; without review, privileged roles accumulate unnoticed.' } else { $null })) | Out-Null
        }
    }

    Write-CAInvLog -Level 'INFO' -Domain $domain -Message "$($assignments.Count) active role assignments; $($gaUsers.Count) permanent GA users."
}

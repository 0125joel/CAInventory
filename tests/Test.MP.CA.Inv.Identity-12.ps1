function Test-MpCAInvIdentity12 {
    [MaesterTest(Id='MP.CA.Inv.Identity-12',Title='Access reviews for privileged roles',Product='entra',Feature='identity-governance',Area='privileged-access',ResourceType='DirectoryRole',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cis-m365:5.3.3',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'AccessReview.Read.All', 'Organization.Read.All'
    $link = [ordered]@{ 'Create an access review of Microsoft Entra roles in PIM' = 'https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review' }
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'Access reviews need Entra ID P2 or Entra ID Governance, and your tenant has neither.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Entra ID P2 or Entra ID Governance') }
        $definitions = @(Read-CAInvGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0)
        # CIS 5.3.3 (Maester Test-MtCisPrivilegedRoleAccessReviews): these six roles.
        $roleList = [ordered]@{
            '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
            '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
            'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
            '69091246-20e8-4a56-aa4d-066075b2a7a8' = 'Teams Administrator'
            '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
            'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
        }
        # Learn (accessreviews-scope-concept): which assignments of all users a review of a role covers: Active, Eligible, both or none.
        # A review of only inactive users, guests, chosen people or service principals covers none.
        function Get-ReviewedAssignment($Definition, $RoleId) {
            $scope = Get-CAInvProperty -InputObject $Definition -Path 'scope' -Default $null
            $who = @(Get-CAInvProperty -InputObject $scope -Path 'principalScopes' -Default @() | Where-Object { $_ })
            $active = { [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -notlike '*InactiveUsersQueryScope' }
            if ($who.Count -gt 0 -and @($who | Where-Object $active | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'query' -Default '') -match '(^|/)users/?$' }).Count -eq 0) { return }
            foreach ($resource in @(@($scope) + @(Get-CAInvProperty -InputObject $scope -Path 'resourceScopes' -Default @()) | Where-Object { $_ } | Where-Object $active)) {
                $query = [string](Get-CAInvProperty -InputObject $resource -Path 'query' -Default '')
                if ($query -notmatch [regex]::Escape($RoleId) -or $query -match 'microsoft\.graph\.servicePrincipal|userType eq') { continue }
                if ($query -match 'roleEligibilitySchedule') { 'Eligible' } elseif ($query -match 'roleAssignmentSchedule') { 'Active' } else { 'Active', 'Eligible' }
            }
        }
        $rows = @(foreach ($roleId in $roleList.Keys) {
            $matching = @($definitions | Where-Object {
                $queries = @(Get-CAInvProperty -InputObject $_ -Path 'scope.query' -Default '') +
                    @(@(Get-CAInvProperty -InputObject $_ -Path 'scope.resourceScopes' -Default @()) | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'query' -Default '' })
                ($queries -join ' ') -match [regex]::Escape($roleId)
            })
            $regular = @($matching | Where-Object {
                $pattern = [string](Get-CAInvProperty -InputObject $_ -Path 'settings.recurrence.pattern.type' -Default '')
                $interval = [int](Get-CAInvProperty -InputObject $_ -Path 'settings.recurrence.pattern.interval' -Default 0)
                $range = [string](Get-CAInvProperty -InputObject $_ -Path 'settings.recurrence.range.type' -Default '')
                $range -eq 'noEnd' -and (($pattern -eq 'weekly' -and $interval -ge 1 -and $interval -le 4) -or ($pattern -in @('absoluteMonthly', 'relativeMonthly') -and $interval -eq 1))
            })
            $covers = @($regular | ForEach-Object { Get-ReviewedAssignment $_ $roleId } | Select-Object -Unique)
            [pscustomobject]@{
                Role = $roleList[$roleId]
                'Access review' = $(if ($regular.Count -gt 0) { @($regular | ForEach-Object { [string]$_.displayName }) -join ', ' } elseif ($matching.Count -gt 0) { @($matching | ForEach-Object { [string]$_.displayName }) -join ', ' } else { 'None' })
                Result = $(if ($covers.Count -eq 2) { 'At least monthly, no end date' } elseif ($covers.Count -eq 1) { "Covers only some holders: only $($covers[0].ToLowerInvariant()) assignments" } elseif ($regular.Count -gt 0) { 'Covers only some holders: not all users' } elseif ($matching.Count -gt 0) { 'Not at least monthly, or it ends' } else { 'No access review' })
                Covered = ($covers.Count -eq 2)
                Partly = ($regular.Count -gt 0 -and $covers.Count -lt 2)
            }
        })
        $missing = @($rows | Where-Object { -not $_.Covered })
        $table = @($rows | Select-Object Role, 'Access review', Result)
        $evidence = [pscustomobject]@{ definitions = $definitions; roles = $rows }
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "Each of the $($roleList.Count) privileged roles has an access review of all users that repeats at least monthly and has no end date." -Table $table -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $none = @($missing | Where-Object { $_.'Access review' -eq 'None' })
        $partly = @($missing | Where-Object Partly)
        $weak = @($missing | Where-Object { $_.'Access review' -ne 'None' -and -not $_.Partly })
        $steps = @(
            if ($weak.Count -gt 0) { "Replace the review of $(Format-CAInvFixName @($weak.Role)): the current one, $(Format-CAInvFixName @($weak.'Access review')), ends or repeats less than monthly." }
            if ($partly.Count -gt 0) { "Make a new review for $(Format-CAInvFixName @($partly.Role)): the current one, $(Format-CAInvFixName @($partly.'Access review')), leaves out some of the people who hold the role." }
            'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Access reviews** and select **New**.'
            "Choose the role and set the values in the table. Do this for $(Format-CAInvFixName @($missing.Role) -Max 6)."
            'Choose reviewers who know who needs the role, and decide what happens when a reviewer does not answer.'
            'Run the test again.'
        )
        $fix = Format-CAInvFix -Goal "give $(Format-CAInvCount $missing.Count 'role') a review that keeps coming back." -Steps $steps -Settings ([ordered]@{ 'Frequency' = 'Weekly or Monthly'; 'End' = 'Never'; 'Users scope' = 'Users and Groups, not only inactive users'; 'Assignment type' = 'All active and eligible assignments' }) -WatchOut @(
            'Do not let a review remove your emergency accounts.'
            'Do not let administrators approve only themselves.'
        ) -Link $link
        return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $missing.Count 'privileged role') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no access review of all users that repeats at least monthly without an end date." -Table $table -Expected 'Global, Exchange, SharePoint, Teams, Security and Privileged Role Administrator each have an access review that repeats weekly or monthly, with no end date (CIS 5.3.3), and covers all users with an active or eligible assignment.' -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged access-review data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}

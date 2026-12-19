function Test-MpCAInvIdentity12 {
    [MaesterTest(Id='MP.CA.Inv.Identity-12',Title='Access reviews for privileged roles',Product='entra',Feature='identity-governance',Area='privileged-access',ResourceType='DirectoryRole',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cis-m365:5.3.3',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'Access reviews need Entra ID P2 or Entra ID Governance, and your tenant has neither.' }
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
            [pscustomobject]@{
                Role = $roleList[$roleId]
                'Access review' = $(if ($regular.Count -gt 0) { @($regular | ForEach-Object { [string]$_.displayName }) -join ', ' } elseif ($matching.Count -gt 0) { @($matching | ForEach-Object { [string]$_.displayName }) -join ', ' } else { 'None' })
                Result = $(if ($regular.Count -gt 0) { 'At least monthly, no end date' } elseif ($matching.Count -gt 0) { 'Not at least monthly, or it ends' } else { 'No access review' })
                Covered = ($regular.Count -gt 0)
            }
        })
        $missing = @($rows | Where-Object { -not $_.Covered })
        $table = @($rows | Select-Object Role, 'Access review', Result)
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "Each of the $($roleList.Count) privileged roles has an access review that repeats at least monthly and has no end date." -Table $table -Evidence $definitions
        }
        return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $missing.Count 'privileged role') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no access review that repeats at least monthly without an end date: $(@($missing | ForEach-Object { $_.Role }) -join ', '). Nobody regularly confirms who still needs these roles." -Table $table -Expected 'Global, Exchange, SharePoint, Teams, Security and Privileged Role Administrator each have an access review that repeats weekly (every 1 to 4 weeks) or monthly, with no end date (CIS 5.3.3).' -Evidence $definitions
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged access-review data unavailable: $($_.Exception.Message)" }
}

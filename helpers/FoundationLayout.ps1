function Get-CAInvCountedPolicyRow {
    <#
    .SYNOPSIS
    The policy table of a check: each policy with its state and whether it counts.
    .DESCRIPTION
    -Application is the app that the check is about: a policy that reaches it only through an application filter is marked.
    For a group of apps, -Reach (Get-CAInvApplicationGroupReach) names the apps of the group that a policy does not hold.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string] $Application,
        [AllowNull()] [object] $Reach,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Counted,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Narrowed,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Ready
    )
    Write-CAInvTrace 'helper Get-CAInvCountedPolicyRow'
    $groups = @(
        @{ Policies = $Counted; Text = 'Yes' }
        @{ Policies = $Narrowed; Text = 'Narrowed' }
        @{ Policies = $Ready; Text = '' }
    )
    foreach ($group in $groups) {
        foreach ($policy in @($group.Policies | Where-Object { $_ } | Sort-Object { [string]$_.displayName })) {
            $row = Get-CAInvPolicyRow -Policy $policy
            $text = if ($group.Text -eq 'Narrowed') { "No, narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Label) -join ', ')" } elseif ($group.Text) { $group.Text } elseif ($row.State -eq 'Report-only') { 'No, report-only' } elseif ($row.State -eq 'Off') { 'No, off' } else { 'No, its state is not known' }
            if ($group.Text -eq 'Yes' -and $Application) {
                if ($(if ($Reach) { $policy -in $Reach.Unsure } else { Test-CAInvPolicyMayIncludeApplication -Policy $policy -Application $Application })) { $text = 'Only if its application filter keeps the app in' }
                elseif ((Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.applicationFilter.mode' -Default '') -and (Get-CAInvPolicyApplicationAnswer -Policy $policy -Application $Application)) { $text = 'Yes, its application filter keeps the app in (What If)' }
            }
            $missing = @(if ($Reach -and $group.Text -eq 'Yes') { $Reach.Without[[string]$policy.id] | Where-Object { $_ } })
            if ($missing.Count -gt 0) { $text = "$(if ($text -eq 'Yes') { 'Yes, but' } else { "$text, and" }) not for $($missing -join ', ')" }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $text }
        }
    }
}

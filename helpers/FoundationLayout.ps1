function Get-CAInvCountedPolicyRow {
    <#
    .SYNOPSIS
    The policy table of a check: each policy with its state and whether it counts.
    .DESCRIPTION
    -Application is the app that the check is about: a policy that reaches it only through an application filter is marked.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string] $Application,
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
            $text = if ($group.Text -eq 'Narrowed') { "No, narrowed by $(@(Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Label) -join ', ')" } elseif ($group.Text) { $group.Text } elseif ($row.State -eq 'Report-only') { 'No, report-only' } else { 'No, off' }
            if ($group.Text -eq 'Yes' -and $Application -and (Test-CAInvPolicyMayIncludeApplication -Policy $policy -Application $Application)) { $text = 'Only if its application filter keeps the app in' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $text }
        }
    }
}

function Get-CAInvCoverageRoute {
    <#
    .SYNOPSIS
    Per uncovered user the smallest change to the policies that already count, after which the coverage check passes.
    .DESCRIPTION
    Worked out with the same data and the same rule as Get-CAInvUserCoverage: one policy that covers every sign-in, or a set
    of policies that together leave no slice open. A policy the user is excluded from goes before one the user was never in,
    and then the policies that already cover most other users: a policy for a smaller group often asks more.
    Not changed for a user: a policy that blocks (without -Block), an exclusion of a guest type or a role, because that
    reaches everyone in it, a policy that would still exclude the user after adding it, a policy for guests only for a member, a policy for roles only for someone who is not judged
    as an administrator, and for a guest a policy that holds no guest or that requires a managed device (without -ManagedDevice).
    .OUTPUTS
    User, Open (names of the policies to end the exclusion in), Group (one of those exclusions is a group), Add (names of the
    policies to add the user to), Device (names among those that also require a managed device), Blocked (names of blocking policies that leave the user out) and Found ($false: nothing fits).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Coverage,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $User,
        # Only these policies may be changed, so none with an empty list. Without it: every policy that counts.
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [switch] $Block,
        # The check asks for a managed device, so a policy that requires one is what the user needs.
        [switch] $ManagedDevice
    )
    Write-CAInvTrace 'helper Get-CAInvCoverageRoute'
    $basis = Get-CAInvProperty $Coverage 'Basis' $null
    function New-EmptyRoute($Who) { [pscustomobject]@{ User = $Who; Open = @(); Group = $false; Add = @(); Device = @(); Blocked = @(); Found = $false } }
    if (-not $basis) { foreach ($item in $User) { New-EmptyRoute $item }; return }
    $sets = @{ Groups = $basis.Groups; Roles = $basis.Roles }
    $scopes = [ordered]@{}
    foreach ($scope in @($basis.Plain) + @($basis.Sliced)) { if ($scope) { $scopes[[string]$scope.Policy.id] = $scope } }
    $plain = @($basis.Plain | Where-Object { $_ } | ForEach-Object { [string]$_.Policy.id })
    $slices = @($basis.Slices | Where-Object { $_ })
    $allowed = @($Policies | Where-Object { $_ } | ForEach-Object { [string]$_.id })
    $facts = @{}
    foreach ($id in $scopes.Keys) {
        $scope = $scopes[$id]
        $peers = 0
        foreach ($peer in $basis.CoveredUsers) {
            if ((Test-CAInvUserInScope -Scope $scope -UserId ([string]$peer.id) -GuestType (Get-CAInvUserGuestType -User $peer) @sets).State -eq 'Covered') { $peers++ }
        }
        $facts[$id] = @{
            Peers     = $peers
            Fixed     = ($null -ne $Policies -and $id -notin $allowed) -or (-not $Block -and (Test-CAInvPolicyBlocks $scope.Policy))
            Blocks    = -not $Block -and (Test-CAInvPolicyBlocks $scope.Policy)
            GuestOnly = Test-CAInvPolicyOnlyGuests $scope.Policy
            Device    = -not $Block -and -not $ManagedDevice -and (Test-CAInvPolicyKeepsUnmanagedOut $scope.Policy)
            RoleOnly  = $scope.OnlyRoles
        }
    }
    $known = @{}
    foreach ($item in @($User | Where-Object { $_ })) {
        $type = Get-CAInvUserGuestType -User $item.User
        $change = @{}
        $viaGroup = @{}
        foreach ($id in $scopes.Keys) {
            $state = Test-CAInvUserInScope -Scope $scopes[$id] -UserId ([string]$item.Id) -GuestType $type @sets
            $fact = $facts[$id]
            # An exclusion shows only for a policy that includes the user, but it would win after the user is added too.
            $barred = $false
            if ($state.State -eq 'NotIncluded' -and -not $fact.Fixed) {
                $wide = $scopes[$id].PSObject.Copy()
                $wide.IncludeAll = $true
                $barred = (Test-CAInvUserInScope -Scope $wide -UserId ([string]$item.Id) -GuestType $type @sets).State -ne 'Covered'
            }
            $change[$id] = if ($state.State -eq 'Covered') { 'None' }
                elseif ($state.State -eq 'Unknown' -or $fact.Fixed -or $barred -or ($type -and $fact.Device)) { '' }
                elseif ($state.State -eq 'Excluded') { if ($state.Via -in 'user', 'group') { 'Open' } else { '' } }
                elseif ($type) { if ($fact.GuestOnly -or $fact.Peers -gt 0) { 'Add' } else { '' } }
                elseif ($fact.GuestOnly -or ($fact.RoleOnly -and -not $basis.Administrators)) { '' }
                else { 'Add' }
            $viaGroup[$id] = $state.Via -eq 'group'
        }
        # Users with the same options get the same route, so that is worked out once.
        $key = @($scopes.Keys | ForEach-Object { "$($change[$_])$($viaGroup[$_])" }) -join '|'
        if (-not $known.ContainsKey($key)) {
            $ways = [System.Collections.Generic.List[object]]::new()
            foreach ($id in $plain) { if ($change[$id]) { $ways.Add([pscustomobject]@{ Ids = @($id); Blocked = @() }) } }
            if ($slices.Count -gt 0) {
                $needed = [System.Collections.Generic.List[object]]::new()
                $blocked = [System.Collections.Generic.List[string]]::new()
                $complete = $true
                foreach ($slice in $slices) {
                    $ids = @($slice.Policies | ForEach-Object { [string]$_.id })
                    $options = @($ids | Where-Object { $change[$_] })
                    if ($options.Count -gt 0) { $needed.Add($options); continue }
                    # Whether this application counts is not known, so it asks for no change.
                    if (Get-CAInvProperty -InputObject $slice -Path 'Doubt' -Default '') { continue }
                    $stops = @($ids | Where-Object { $facts[$_].Blocks })
                    if ($stops.Count -eq 0) { $complete = $false; break }
                    foreach ($id in $stops) { $blocked.Add([string]$scopes[$id].Name) }
                }
                if ($complete) {
                    # Leave out what is not needed: first policies the user is not in, then those that cover few others.
                    $chosen = [System.Collections.Generic.List[string]]::new([string[]]@($needed | ForEach-Object { $_ } | Select-Object -Unique))
                    foreach ($id in @($chosen | Sort-Object @{ Expression = { @{ Add = 0; Open = 1; None = 2 }[$change[$_]] } }, @{ Expression = { $facts[$_].Peers } }, @{ Expression = { $_ }; Descending = $true })) {
                        $rest = @($chosen | Where-Object { $_ -ne $id })
                        if (@($needed | Where-Object { $options = $_; @($options | Where-Object { $_ -in $rest }).Count -eq 0 }).Count -eq 0) { $null = $chosen.Remove($id) }
                    }
                    $ways.Add([pscustomobject]@{ Ids = $chosen.ToArray(); Blocked = @($blocked | Select-Object -Unique) })
                }
            }
            $best = @($ways | Sort-Object @{ Expression = { $ids = $_.Ids; [int](@($ids | Where-Object { $change[$_] -eq 'Add' }).Count -gt 0) } },
                @{ Expression = { $ids = $_.Ids; @($ids | Where-Object { $change[$_] -ne 'None' -and $facts[$_].Device }).Count } },
                @{ Expression = { $ids = $_.Ids; [int](@($ids | Where-Object { $change[$_] -ne 'None' } | ForEach-Object { $facts[$_].Peers }) | Measure-Object -Minimum).Minimum }; Descending = $true },
                @{ Expression = { $ids = $_.Ids; @($ids | Where-Object { $change[$_] -ne 'None' }).Count } }) | Select-Object -First 1
            $known[$key] = if (-not $best) { New-EmptyRoute $null } else {
                $open = @($best.Ids | Where-Object { $change[$_] -eq 'Open' })
                [pscustomobject]@{
                    User = $null; Found = $true; Blocked = $best.Blocked
                    Device = @($best.Ids | Where-Object { $change[$_] -ne 'None' -and $facts[$_].Device } | ForEach-Object { $scopes[$_].Name } | Sort-Object)
                    Open = @($open | ForEach-Object { $scopes[$_].Name } | Sort-Object); Group = @($open | Where-Object { $viaGroup[$_] }).Count -gt 0
                    Add = @($best.Ids | Where-Object { $change[$_] -eq 'Add' } | ForEach-Object { $scopes[$_].Name } | Sort-Object)
                }
            }
        }
        $route = $known[$key].PSObject.Copy()
        $route.User = $item
        $route
    }
}

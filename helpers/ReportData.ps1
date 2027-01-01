function Measure-CAInvUserMethodMinimum {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $User,
        [Parameter(Mandatory)] $Map
    )
    $best = 0
    $strongest = $null
    $hasMfaMethod = $false
    $unresolved = $false
    $unknownMethod = $false
    $certificate = $false
    foreach ($method in $User.Methods) {
        $entry = $Map.methods.PSObject.Properties[$method]
        if (-not $entry) { $unresolved = $true; $unknownMethod = $true; continue }
        $weight = [int]$entry.Value.weight
        if ($weight -gt $best) { $best = $weight }
        if ($null -eq $strongest -or $weight -gt $strongestWeight -or ($weight -eq $strongestWeight -and [string]::CompareOrdinal([string]$method, $strongest) -lt 0)) {
            $strongest = [string]$method
            $strongestWeight = $weight
        }
        if ((Get-CAInvProperty $entry.Value 'mfaStrength') -eq $true) { $hasMfaMethod = $true }
        elseif ($null -eq (Get-CAInvProperty $entry.Value 'mfaStrength')) { $unresolved = $true; $certificate = $true }
    }
    # Why it is open: Method (not in the map), Certificate (the tenant rules decide), Legacy or NotRead.
    $open = ''
    $meets = $true
    if ($null -ne $Map.defaultMinimumWeight) {
        if ($best -lt [int]$Map.defaultMinimumWeight) { $meets = if ($unresolved) { $null } else { $false } }
    }
    elseif (-not $hasMfaMethod) {
        # Learn: a multifactor certificate meets the MFA strength. What the tenant made of its certificates is known already.
        $state = [string](Get-CAInvProperty $User 'PhishingResistance.State' '')
        if ($certificate -and $state -eq 'Yes') { $meets = $true }
        elseif ($certificate -and $state -ne 'No') { $meets = $null; $open = if ($state -eq 'NotRead') { 'NotRead' } else { 'Certificate' } }
        else { $meets = if ($unknownMethod -and $User.MfaRegistered) { $null } else { $false } }
    }
    $allowed = [string](Get-CAInvProperty $User 'Allowed' 'Yes')
    if ($allowed -eq 'No') { $meets = $false }
    elseif ($allowed -ne 'Yes' -and $false -ne $meets) { $meets = $null; $open = $allowed }
    if ($null -eq $meets -and -not $open) { $open = 'Method' }
    @{ StrongestMethod = $strongest; BestWeight = $best; Unresolved = $unresolved; MeetsMinimum = $meets; NotAllowed = $allowed -eq 'No'; Open = $open }
}

function Get-CAInvMethodReport {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvMethodReport'
    $usage = Read-CAInvMethodUsage
    $window = Get-CAInvProperty $usage.Window 'Effective'
    $report = [ordered]@{
        Rows = @(); UnknownMethods = @($usage.Unknown); UnmatchedUsage = @()
        UsersWithoutPreferredMethodField = $null; MigrationState = $null; Error = $null
        Usage = @{ Measured = [bool]$usage.Measured; Reason = [string]$usage.Reason; WindowDays = $(if ($null -ne $window) { [int]$window } else { $null }); GapNote = (Format-CAInvMethodGapNote -Coverage $usage).Trim() }
    }
    try { $registration = Get-CAInvMethodRegistrationMatrix }
    catch {
        $report.Error = $_.Exception.Message
        return $report
    }
    $totals = $usage.Totals
    $report.Rows = @(foreach ($row in $registration.Rows) {
        $observed = if (-not $usage.Measured) { $null }
            elseif ($totals.ContainsKey($row.Method)) { $totals[$row.Method] }
            elseif (@($usage.Unknown).Count -eq 0) { 0 }
            else { $null }
        [pscustomobject]@{
            Method = $row.Method; State = $row.State; RegisteredUsers = $row.RegisteredUsers
            DefaultUsers = $row.DefaultUsers; StrengthEligible = $row.StrengthEligible; Observed = $observed
        }
    })
    if ($usage.Measured) {
        $configIds = @($report.Rows | ForEach-Object { $_.Method })
        $report.UnmatchedUsage = @($totals.Keys | Where-Object { $_ -notin $configIds } | Sort-Object |
            ForEach-Object { [pscustomobject]@{ Method = $_; Observed = $totals[$_] } })
    }
    $report.UsersWithoutPreferredMethodField = $registration.UsersWithoutPreferredMethodField
    $report.MigrationState = $registration.MigrationState
    $report
}

function Get-CAInvRegistrationReport {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvRegistrationReport'
    $readiness = $null
    $usersError = $null
    # The rollout page needs guest administrators too, as Auth-12 judges them. A guest row that cannot be read must not
    # cost the page its members, so the members are then read on their own; Auth-12 still decides the wave.
    try { $readiness = @(Read-CAInvRegistrationReadiness -IncludeGuestAdmin) }
    catch {
        Write-CAInvTrace "registration report without guest administrators: $($_.Exception.Message)"
        try { $readiness = @(Read-CAInvRegistrationReadiness) }
        catch { $usersError = $_.Exception.Message }
    }

    $signInRead = $true
    $signInReason = $null
    $identity = @{}
    try {
        foreach ($identityUser in @(Read-CAInvIdentityUser)) { $identity[[string]$identityUser.id] = $identityUser }
    }
    catch {
        $signInRead = $false
        $signInReason = $_.Exception.Message
    }

    $map = $null
    try { $map = Read-CAInvConfig 'method-strength-map' } catch { $map = $null }

    # Learn: the registration report leaves out external MFA. A user with a registered external method counts as registered, as in Auth-13.
    # One read serves the page and the End users wave: both get the same rows, updated here.
    $candidates = @($readiness | Where-Object { $_ -and -not $_.IsGuest -and -not $_.NoRegistrationRow -and -not $_.MfaRegistered } | ForEach-Object { [string]$_.Id })
    $external = @{}
    $externalUnread = @{}
    $externalGone = @()
    try { $external = Get-CAInvExternalMfaUser -UserId $candidates -Unread ([ref]$externalUnread) -Gone ([ref]$externalGone) }
    catch {
        # Without the methods policy nobody who is not registered can be told apart: they are unknown, not not registered.
        Write-CAInvTrace "registration report without external MFA: $($_.Exception.Message)"
        $externalUnread = @{}
        foreach ($id in $candidates) { $externalUnread[$id] = "the authentication methods policy could not be read ($($_.Exception.Message))" }
    }
    if ($null -ne $readiness) {
        # Graph no longer knows this user (404): the user is left out of the page and of the waves.
        $goneIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($externalGone), [System.StringComparer]::OrdinalIgnoreCase)
        $readiness = @($readiness | Where-Object { -not ($_ -and $goneIds.Contains([string]$_.Id)) })
        foreach ($row in $readiness) {
            $rowId = [string]$row.Id
            if ($external[$rowId]) { $row.MfaRegistered = $true }
            $row | Add-Member -NotePropertyName ExternalMfaUnknown -NotePropertyValue ([string]$externalUnread[$rowId]) -Force
        }
    }
    $externalUnknown = @(@($readiness) | Where-Object { $_ -and $_.ExternalMfaUnknown })

    $users = @(foreach ($user in $(if ($null -ne $readiness) { $readiness } else { @() })) {
        # This page lists members with a registration row only.
        if ($user.IsGuest -or $user.NoRegistrationRow) { continue }
        $id = [string]$user.Id
        $displayName = $null
        $lastSignIn = $null
        if ($signInRead -and $identity.ContainsKey($id)) {
            $displayName = Get-CAInvProperty $identity[$id] 'displayName' $null
            $value = Get-CAInvProperty -InputObject $identity[$id] -Path 'signInActivity.lastSuccessfulSignInDateTime' -Default $null
            if (-not [string]::IsNullOrWhiteSpace([string]$value)) {
                $parsed = [datetimeoffset]::MinValue
                if ($value -is [datetimeoffset]) { $parsed = $value }
                elseif ($value -is [datetime]) { $parsed = [datetimeoffset]::new($value.ToUniversalTime()) }
                elseif (-not [datetimeoffset]::TryParse([string]$value, [cultureinfo]::InvariantCulture,
                        [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                    $parsed = $null
                }
                if ($null -ne $parsed) { $lastSignIn = $parsed.UtcDateTime }
            }
        }
        $minimum = if ($map) { Measure-CAInvUserMethodMinimum -User $user -Map $map }
            else { @{ StrongestMethod = $null; MeetsMinimum = $null } }
        # As in Auth-13: external MFA that counts meets the minimum, but a weight minimum cannot judge it. Not read is not No.
        if ($map -and $external[$id] -and $minimum.MeetsMinimum -ne $true) { $minimum.MeetsMinimum = if ($null -eq $map.defaultMinimumWeight) { $true } else { $null } }
        elseif ($minimum.MeetsMinimum -eq $false -and $user.ExternalMfaUnknown) { $minimum.MeetsMinimum = $null }
        [pscustomobject]@{
            Id = $id; UserPrincipalName = $user.UserPrincipalName; DisplayName = $displayName
            IsAdmin = $user.IsAdmin; MfaRegistered = ($user.MfaRegistered -or [bool]$external[$id]); PhishingResistant = $user.PhishingResistant
            ExternalMfaUnknown = [string]$user.ExternalMfaUnknown
            Methods = [string[]]@($user.Methods); DefaultMethod = $user.DefaultMethod; DefaultMethodKnown = $user.DefaultMethodKnown
            StrongestMethod = $minimum.StrongestMethod; MeetsMinimum = $minimum.MeetsMinimum
            LastSuccessfulSignIn = $lastSignIn; LastSuccessfulSignInKnown = ($null -ne $lastSignIn)
        }
    })

    [pscustomobject]@{
        Users = $users
        Readiness = $readiness
        UsersError = $usersError
        ExternalMfa = [pscustomobject]@{ Unknown = $externalUnknown.Count; Reason = [string]($externalUnknown | Select-Object -First 1).ExternalMfaUnknown }
        SignIn = @{ Read = $signInRead; Reason = $signInReason }
        Matrix = Get-CAInvMethodReport
    }
}

function Get-CAInvPackVersion {
    [CmdletBinding()]
    param()
    try {
        $manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../maester-pack.json') -Raw -ErrorAction Stop | ConvertFrom-Json
        $version = [string]$manifest.Version
        if ([string]::IsNullOrWhiteSpace($version)) { 'unknown' } else { $version }
    }
    catch { 'unknown' }
}

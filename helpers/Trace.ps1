function Get-CAInvTracePath {
    <#
    .SYNOPSIS
    Returns the trace file of the current run, or $null when CAInventory.Trace is not true.
    .DESCRIPTION
    The setting is read once per run. The first call of a run that has the trace on creates
    test-results/CAInventory-trace-<UTC time>.log in the current folder. A trace is diagnostics only: when the
    setting is not a boolean or the file cannot be made, the run goes on without it and one warning says why.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $token = Get-CAInvRunToken
    $state = $script:CAInvTraceState
    if ($state -and $null -ne $token -and [object]::ReferenceEquals($state.Token, $token)) { return $state.Path }
    $setting = try { Get-MtSetting -Name 'CAInventory.Trace' -Default $false } catch { $false }
    if ($setting -isnot [bool]) {
        if ($null -ne $token) { Write-Warning 'CAInventory.Trace must be true or false. No trace is written.' -WarningAction Continue }
        $setting = $false
    }
    # Outside a Maester run there is no token: the setting is then read on every call, and an open trace goes on.
    # A trace that failed stays off, so the warning comes once.
    if ($setting -and $state -and $null -eq $token -and $null -eq $state.Token -and ($state.Path -or $state.Failed)) { return $state.Path }
    $path = $null
    if ($setting) {
        try {
            $folder = Join-Path (Get-Location -PSProvider FileSystem).ProviderPath 'test-results'
            $null = [System.IO.Directory]::CreateDirectory($folder)
            $path = Join-Path $folder ('CAInventory-trace-{0:yyyy-MM-dd-HHmmss-fff}.log' -f [datetime]::UtcNow)
            [System.IO.File]::WriteAllText($path, '')
        }
        catch {
            Write-Warning "The trace file could not be made: $($_.Exception.Message)" -WarningAction Continue
            $path = $null
        }
    }
    $script:CAInvTraceState = @{ Token = $token; Path = $path; Check = $null; Failed = $setting -and -not $path }
    if ($path) { Add-CAInvTraceLine -Path $path -Message "run start pack=$(Get-CAInvPackVersion) maester=$((Get-Module -Name Maester | Select-Object -First 1).Version) powershell=$($PSVersionTable.PSVersion)" }
    # Not $path: the first line may have found that the file cannot be written.
    $script:CAInvTraceState.Path
}

function Add-CAInvTraceLine {
    <#
    .SYNOPSIS
    Appends one line to the trace file: UTC time, the check in brackets and the message. Never throws.
    .DESCRIPTION
    User principal names are replaced by <upn> and line breaks by a space. The parallel sign-in reads write to the
    same file, so a locked file is tried again for a short time. When that fails the trace stops for this run: a file
    that went away or stays locked must not slow down every following read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Message,
        [string] $CheckId = '-'
    )
    $text = ($Message -replace '\s+', ' ') -replace "(?i)(?:[^\s/'""=(,;]|(?<=\w)'(?=\w))+(?:(?:@|%40|%2540)[^\s/'""?&),;]+|(?:#|%23)EXT(?:#|%23))", '<upn>'
    $line = [string]::Format([cultureinfo]::InvariantCulture, '{0:yyyy-MM-ddTHH:mm:ss.fffZ} [{1}] {2}{3}', [datetime]::UtcNow, $CheckId, $text, [Environment]::NewLine)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($line)
    # Opened for this line only and for one writer: with two, one overwrites the line of the other. Windows can still
    # let a reader follow the file; on macOS and Linux .NET only keeps other writers out with None.
    $share = if ($IsWindows) { 'Read' } else { 'None' }
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $stream = $null
        try { $stream = [System.IO.FileStream]::new($Path, 'Append', 'Write', $share); $stream.Write($bytes, 0, $bytes.Length); return }
        catch { [System.Threading.Thread]::Sleep(5) }
        finally { if ($stream) { $stream.Dispose() } }
    }
    if ($script:CAInvTraceState -and $script:CAInvTraceState.Path -eq $Path) {
        $script:CAInvTraceState.Path = $null
        $script:CAInvTraceState.Failed = $true
        Write-Warning "The trace stopped: $Path cannot be written." -WarningAction Continue
    }
}

function Write-CAInvTrace {
    <#
    .SYNOPSIS
    Writes one line to the trace of this run (CAInventory.Trace). Does nothing when the trace is off.
    .DESCRIPTION
    The first line of a check is preceded by 'check start'; Complete-CAInvTest writes 'check done'. A check that
    ended without a result, for example on a time-out, is named when the next check starts.
    Parallel runspaces cannot call pack helpers; the sign-in reader writes its own lines to the same file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Message)
    $path = Get-CAInvTracePath
    if (-not $path) { return }
    $checkId = [string](Get-CAInvCurrentCheckId)
    $check = $script:CAInvTraceState.Check
    if ($checkId -and (-not $check -or $check.Id -ne $checkId)) {
        if ($check -and -not $check.Done) { Add-CAInvTraceLine -Path $path -CheckId $check.Id -Message 'check ended without a result' }
        $script:CAInvTraceState.Check = @{ Id = $checkId; Done = $false; Watch = [System.Diagnostics.Stopwatch]::StartNew() }
        Add-CAInvTraceLine -Path $path -CheckId $checkId -Message 'check start'
    }
    Add-CAInvTraceLine -Path $path -CheckId $(if ($checkId) { $checkId } else { '-' }) -Message $Message
}

function Complete-CAInvCheckTrace {
    <#
    .SYNOPSIS
    Writes the 'check done' line of the running check: outcome, seconds, and the reason of a skip.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Outcome, [string] $Reason)
    if (-not (Get-CAInvTracePath)) { return }
    # Before the time is read: this also opens a check that reached its result without any read.
    Write-CAInvTrace "check result $Outcome$(if ($Reason) { " reason=$Reason" })"
    $check = $script:CAInvTraceState.Check
    if (-not $check) { return }
    $check.Done = $true
    Write-CAInvTrace "check done seconds=$(Format-CAInvTraceSecond $check.Watch)"
}

function Format-CAInvTraceSecond {
    # Elapsed seconds with a decimal point in every culture.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)] [System.Diagnostics.Stopwatch] $Watch)
    $Watch.Elapsed.TotalSeconds.ToString('0.000', [cultureinfo]::InvariantCulture)
}

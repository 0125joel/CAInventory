function Get-CAInvLegacyClientApp {
    [CmdletBinding()]
    param()
    @(
        'Exchange ActiveSync', 'IMAP', 'IMAP4', 'POP', 'POP3', 'SMTP',
        'Authenticated SMTP', 'MAPI', 'MAPI Over HTTP', 'Other clients',
        'Autodiscover', 'Exchange Online PowerShell', 'Exchange Web Services',
        'Offline Address Book', 'Outlook Anywhere (RPC over HTTP)', 'Outlook Service',
        'Reporting Web Services'
    )
}

function Read-CAInvLegacyNonInteractiveSignIn {
    <#
    .SYNOPSIS
    Returns the non-interactive sign-ins with a legacy client of the last -Days days, and whether the log holds sign-ins.
    .DESCRIPTION
    Graph filters on the legacy clients, as Microsoft Learn describes (Identify legacy authentication use), so the
    read does not grow with the token refreshes of the tenant. No legacy sign-in and an empty log look the same in
    that answer, so without a legacy sign-in one sign-in per day is asked for as well: HasData is false when the
    whole window holds none. Both reads are cached for the run (Read-CAInvSignInLog).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [ValidateRange(1, 30)] [int] $Days)
    Write-CAInvTrace 'helper Read-CAInvLegacyNonInteractiveSignIn'
    $rows = @(Read-CAInvSignInLog -Kind NonInteractiveLegacy -Days $Days)
    $hasData = $rows.Count -gt 0 -or @(Read-CAInvSignInLog -Kind NonInteractiveSample -Days $Days).Count -gt 0
    [pscustomobject]@{ Rows = $rows; HasData = $hasData }
}

function Get-CAInvSuccessfulLegacySignIn {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $SignIn)
    Write-CAInvTrace 'helper Get-CAInvSuccessfulLegacySignIn'
    $allowlist = @(Get-CAInvLegacyClientApp)
    foreach ($event in $SignIn) {
        $client = [string](Get-CAInvProperty $event 'clientAppUsed' '')
        if ($client.Trim() -notin $allowlist) { continue }
        $errorCode = Get-CAInvProperty $event 'status.errorCode'
        if ($null -eq $errorCode) { throw 'A legacy-client sign-in has no status error code.' }
        if ([int]$errorCode -eq 0) { $event }
    }
}

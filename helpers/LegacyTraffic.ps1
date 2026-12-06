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

function Get-CAInvSuccessfulLegacySignIn {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $SignIn)
    $allowlist = @(Get-CAInvLegacyClientApp)
    foreach ($event in $SignIn) {
        $client = [string](Get-CAInvProperty $event 'clientAppUsed' '')
        if ($client.Trim() -notin $allowlist) { continue }
        $errorCode = Get-CAInvProperty $event 'status.errorCode'
        if ($null -eq $errorCode) { throw 'A legacy-client sign-in has no status error code.' }
        if ([int]$errorCode -eq 0) { $event }
    }
}

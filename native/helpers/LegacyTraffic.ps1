function Get-CaiLegacyClientApp {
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

function Get-CaiSuccessfulLegacySignIn {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $SignIn)
    $allowlist = @(Get-CaiLegacyClientApp)
    foreach ($event in $SignIn) {
        $client = [string](Get-CaiProperty $event 'clientAppUsed' '')
        if ($client.Trim() -notin $allowlist) { continue }
        $errorCode = Get-CaiProperty $event 'status.errorCode'
        if ($null -eq $errorCode) { throw 'A legacy-client sign-in has no status error code.' }
        if ([int]$errorCode -eq 0) { $event }
    }
}

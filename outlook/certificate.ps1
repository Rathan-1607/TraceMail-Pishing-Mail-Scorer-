param([ValidateSet('Trust','Serve','Test','Remove')][string]$Mode = 'Serve')
$ErrorActionPreference = 'Stop'
$label = 'TraceMail Outlook local HTTPS'
$subject = 'CN=localhost, OU=TraceMail Outlook'
$now = [DateTimeOffset]::UtcNow
function New-LocalLeaf {
    $key = [Security.Cryptography.RSACng]::new(2048)
    $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $subject, $key, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $names = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $names.AddDnsName('localhost')
    $req.CertificateExtensions.Add($names.Build())
    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('DigitalSignature, KeyEncipherment',$true))
    $purposes = [Security.Cryptography.OidCollection]::new()
    [void]$purposes.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($purposes,$false))
    return $req.CreateSelfSigned($now.AddMinutes(-5),$now.AddDays(90))
}

if ($Mode -eq 'Test') {
    # Ephemeral fixture for an isolated browser test. No certificate store access.
    $leaf = New-LocalLeaf
} else {
    $personal = [Security.Cryptography.X509Certificates.X509Store]::new('My','CurrentUser')
    $personal.Open('ReadOnly')
    $owned = @($personal.Certificates | Where-Object {
        $_.FriendlyName -eq $label -and $_.Subject -eq $subject -and $_.HasPrivateKey
    })
    $personal.Close()
    $roots = [Security.Cryptography.X509Certificates.X509Store]::new('Root','CurrentUser')
    $roots.Open('ReadOnly')
    $trustedIds = @($roots.Certificates | ForEach-Object { $_.Thumbprint })
    $roots.Close()
    if ($Mode -eq 'Remove') {
        foreach ($cert in $owned) {
            $thumb = $cert.Thumbprint
            if (Test-Path "Cert:\CurrentUser\Root\$thumb") {
                Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$thumb"
            }
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$thumb" -DeleteKey
        }
        return
    }
    $leaf = $owned | Where-Object { $_.NotAfter -gt (Get-Date) } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($Mode -eq 'Trust') {
        if (!$leaf) {
            $new = New-LocalLeaf
            $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'UserKeySet, PersistKeySet, Exportable'
            $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($new.Export('Pfx',''), '', $flags)
            $cert.FriendlyName = $label
            $store = [Security.Cryptography.X509Certificates.X509Store]::new('My','CurrentUser')
            $store.Open('ReadWrite')
            try { $store.Add($cert) } finally { $store.Close() }
            $leaf = $cert
        }
        Write-Host "TraceMail HTTPS for localhost only, expires $($leaf.NotAfter)."
        Write-Host "Thumbprint: $($leaf.Thumbprint)"
        if ($trustedIds -notcontains $leaf.Thumbprint) {
            $trusted = [Security.Cryptography.X509Certificates.X509Store]::new('Root','CurrentUser')
            $trusted.Open('ReadWrite')
            try { $trusted.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($leaf.RawData)) }
            finally { $trusted.Close() }
        }
        return
    }
    if (!$leaf -or $trustedIds -notcontains $leaf.Thumbprint) {
        throw 'Run Set up Outlook.cmd first to trust the local TraceMail certificate.'
    }
}
# Only the Node server reads this pipe. No private key files in the synced project.
if (!$env:TRACEMAIL_PFX_PASSWORD) { throw 'Start the server with node outlook/server.cjs.' }
[Convert]::ToBase64String($leaf.Export('Pfx',$env:TRACEMAIL_PFX_PASSWORD))

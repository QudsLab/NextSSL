# One-time setup of the registries that need a token. Run by the owner; nothing is shown, logged or written to disk
# except a temporary signing key, which is deleted at the end.
#
#   powershell -ExecutionPolicy Bypass -File bindings\publish-setup.ps1
#
# It asks for each token (Enter skips a registry), stores it as a secret of the GitHub environment `release`, adds the
# registry to the repository variable PUBLISH_TO, and at the end offers to publish the packages of the current release.
param([string]$Temp = 'D:\Dev\nextssl-cache\tmp\gpg', [switch]$KeyTest)
$ErrorActionPreference = 'Stop'
$repo = 'QudsLab/NextSSL'

function Assert-Exit($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" } }

function Read-Token($text) {
    $s = Read-Host -AsSecureString $text
    (New-Object System.Net.NetworkCredential('', $s)).Password.Trim()
}

function Set-Secret($name, $value) {
    $value | gh secret set $name --env release --repo $repo
    Assert-Exit "secret $name"
}

# A signing key only for the Maven packages. Returns the private and the public part (ASCII armor).
function New-SigningKey {
    $gpg = (Get-Command gpg -ErrorAction SilentlyContinue).Source
    if (-not $gpg) { $gpg = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) 'usr\bin\gpg.exe' }
    if (-not (Test-Path $gpg)) { throw 'gpg not found (it is part of Git for Windows)' }
    if (Test-Path $Temp) { throw "$Temp exists already; remove it first" }
    New-Item -ItemType Directory -Path $Temp | Out-Null
    # the gpg of Git for Windows wants /d/... paths
    $gpgHome = $Temp
    if ($gpg -like '*\usr\bin\gpg.exe') { $gpgHome = '/' + $Temp.Substring(0, 1).ToLower() + $Temp.Substring(2).Replace('\', '/') }
    $gpgArgs = @('--homedir', $gpgHome, '--batch', '--quiet')
    $id = 'NextSSL releases <qudslab@users.noreply.github.com>'
    # gpg reports progress on stderr, which Windows PowerShell would treat as an error
    $ErrorActionPreference = 'Continue'
    try {
        & $gpg @gpgArgs --pinentry-mode loopback --passphrase '""' --quick-generate-key $id rsa4096 sign 5y 2>$null
        Assert-Exit 'gpg key generation'
        $private = (& $gpg @gpgArgs --pinentry-mode loopback --passphrase '""' --armor --export-secret-keys $id 2>$null) -join "`n"
        $public = (& $gpg @gpgArgs --armor --export $id 2>$null) -join "`n"
    }
    finally {
        & (Join-Path (Split-Path $gpg) 'gpgconf.exe') --homedir $gpgHome --kill gpg-agent 2>$null
        Start-Sleep 1
        Remove-Item -Recurse -Force $Temp
    }
    if ($private -notmatch 'BEGIN PGP PRIVATE KEY' -or $public -notmatch 'BEGIN PGP PUBLIC KEY') { throw 'gpg key export failed' }
    @{ Private = $private; Public = $public }
}

if ($KeyTest) {
    $k = New-SigningKey
    "key test ok: private $($k.Private.Length) characters, public $($k.Public.Length) characters, temporary files left: $(Test-Path $Temp)"
    exit 0
}

gh auth status --hostname github.com | Out-Null
Assert-Exit 'gh login'
$on = @((gh variable list --repo $repo --json name,value | ConvertFrom-Json) | Where-Object name -eq 'PUBLISH_TO' |
        ForEach-Object { $_.value -split '\s+' } | Where-Object { $_ })

foreach ($r in @(
        @('crates', 'CARGO_REGISTRY_TOKEN', 'crates.io token (https://crates.io/settings/tokens)'),
        @('hex', 'HEX_API_KEY', 'Hex API key (https://hex.pm/dashboard/keys)'),
        @('luarocks', 'LUAROCKS_API_KEY', 'LuaRocks API key (https://luarocks.org/settings/api-keys)'))) {
    $t = Read-Token "$($r[2]), Enter = skip"
    if ($t) { Set-Secret $r[1] $t; $on += $r[0] }
}

$user = Read-Token 'Maven Central token, username part (https://central.sonatype.com/usertoken), Enter = skip'
if ($user) {
    $pass = Read-Token 'Maven Central token, password part'
    if (-not $pass) { throw 'the password part is empty' }
    Write-Host 'Creating the signing key...'
    $k = New-SigningKey
    Invoke-WebRequest -UseBasicParsing -Method Post -Uri 'https://keyserver.ubuntu.com/pks/add' -Body @{ keytext = $k.Public } | Out-Null
    Set-Secret 'MAVEN_USERNAME' $user
    Set-Secret 'MAVEN_PASSWORD' $pass
    Set-Secret 'MAVEN_GPG_KEY' $k.Private
    $on += 'maven'
}

if ((Read-Host 'RubyGems: is the pending trusted publisher for nextssl saved? (y/N)') -eq 'y') { $on += 'rubygems' }

$on = @($on | Select-Object -Unique)
if (-not $on) { 'Nothing was set.'; exit 0 }
gh variable set PUBLISH_TO --repo $repo --body ($on -join ' ')
Assert-Exit 'variable PUBLISH_TO'
"Registries that are on: $($on -join ', ')"
if ((Read-Host 'Publish the packages of the current release now? (y/N)') -eq 'y') {
    gh workflow run ci.yml --repo $repo --ref main -f only=packages
    Assert-Exit 'starting the publish run'
    "Started: https://github.com/$repo/actions/workflows/ci.yml"
}

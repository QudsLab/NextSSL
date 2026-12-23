# The first version of CommonSSL and TinySSL on pub.dev. pub.dev accepts a new package only from a signed-in person;
# every later version comes from CI. Run by the owner:
#
#   powershell -ExecutionPolicy Bypass -File bindings\first-publish-dart.ps1
#
# It takes the packages that the newest successful "registries" run of ci.yml built and tested on every platform, shows
# them, and asks before each upload. A version on pub.dev can never be replaced or deleted. dart opens the browser for
# the Google sign-in. The Dart SDK (about 200 MB, storage.googleapis.com) goes to D:\Dev\Toolchains\dart when it is missing.
param([string]$Run = '', [string]$Sdk = 'D:\Dev\Toolchains\dart', [string]$Temp = 'D:\Dev\nextssl-cache\tmp\first-publish-dart')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$repo = 'QudsLab/NextSSL'
function Assert-Exit($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" } }

if (Test-Path $Temp) { throw "$Temp exists already; remove it first" }
New-Item -ItemType Directory -Path $Temp | Out-Null
$dart = Join-Path $Sdk 'bin\dart.exe'
if (-not (Test-Path $dart)) {
    $base = 'https://storage.googleapis.com/dart-archive/channels/stable/release/latest/sdk/dartsdk-windows-x64-release.zip'
    $zip = Join-Path $Temp 'dartsdk-windows-x64-release.zip'
    Invoke-WebRequest -UseBasicParsing $base -OutFile $zip
    Invoke-WebRequest -UseBasicParsing "$base.sha256sum" -OutFile "$zip.sha256sum"
    $want = ((Get-Content "$zip.sha256sum" -Raw).Trim() -split '\s+')[0]
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $want) { throw 'the Dart SDK does not match its checksum' }
    Expand-Archive $zip (Join-Path $Temp 'sdk')
    Move-Item (Join-Path $Temp 'sdk\dart-sdk') $Sdk
}
$env:PUB_CACHE = Join-Path $Temp 'pub-cache'

if (-not $Run) {
    # the newest run whose packages passed on all five platforms
    foreach ($r in (gh run list --repo $repo --workflow ci.yml --event workflow_dispatch --limit 30 --json databaseId | ConvertFrom-Json)) {
        $jobs = (gh run view $r.databaseId --repo $repo --json jobs | ConvertFrom-Json).jobs | Where-Object { $_.name -like 'registries / *' }
        if (@($jobs).Count -eq 6 -and -not ($jobs | Where-Object { $_.conclusion -ne 'success' })) { $Run = $r.databaseId; break }
    }
    if (-not $Run) { throw 'no successful registries run found: run ci.yml with only = registries first' }
}
"Packages of run https://github.com/$repo/actions/runs/$Run"
gh run download $Run --repo $repo --name registries-out --dir (Join-Path $Temp 'out')
Assert-Exit 'download of registries-out'

foreach ($p in 'tinyssl', 'commonssl') {
    Push-Location (Join-Path $Temp "out\dart\$p")
    try {
        $ver = ((Get-Content pubspec.yaml) -match '^version: ')[0].Substring(9).Trim()
        $code = curl.exe -s -o NUL -w '%{http_code}' "https://pub.dev/api/packages/$p"
        if ($code -eq '200') { "$p is on pub.dev already: CI publishes its versions"; continue }
        if ($code -ne '404') { throw "pub.dev answered HTTP $code for $p" }
        & $dart pub get; Assert-Exit "$p pub get"
        & $dart run example/example.dart; Assert-Exit "$p example"
        if ((Read-Host "Publish $p $ver to pub.dev for good? Type the package name") -ne $p) { "$p skipped"; continue }
        & $dart pub publish --force; Assert-Exit "$p publish"
        "Now switch on CI for ${p}: https://pub.dev/packages/$p/admin -> Automated publishing -> GitHub Actions:"
        "  repository $repo, tag pattern $p-dart-v{{version}}, enable workflow_dispatch, environment release"
    }
    finally { Pop-Location }
}
"Done. $Temp can be deleted."

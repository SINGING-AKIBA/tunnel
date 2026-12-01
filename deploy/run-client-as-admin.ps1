$ErrorActionPreference = "Stop"
$client = Join-Path $PSScriptRoot "tunnel-client.exe"
if (-not (Test-Path -LiteralPath $client)) {
    throw "找不到 tunnel-client.exe：$client"
}
Start-Process -FilePath $client -ArgumentList @("-desktop") -Verb RunAs

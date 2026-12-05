$ErrorActionPreference = "Stop"

$proxyHost = "127.0.0.1"
$proxyPort = 9877
$proxy = "http://${proxyHost}:${proxyPort}"

# Resolve PacketSail from the distribution's bin directory.
$root = Split-Path -Parent $PSScriptRoot
$packetSail = Join-Path $root "bin\packetsail.exe"

# Discord installation.
$discordDir = Join-Path $env:LOCALAPPDATA "Discord"
$updater = Join-Path $discordDir "Update.exe"

if (-not (Test-Path -LiteralPath $packetSail -PathType Leaf)) {
    throw "PacketSail executable not found: $packetSail"
}

if (-not (Test-Path -LiteralPath $updater -PathType Leaf)) {
    throw "Discord Update.exe could not be found."
}

# Check whether a process is already listening on our port.
$listener = Get-NetTCPConnection `
    -LocalAddress $proxyHost `
    -LocalPort $proxyPort `
    -State Listen `
    -ErrorAction SilentlyContinue |
    Select-Object -First 1

if ($listener) {
    # Verify that the listener belongs to our PacketSail.
    $ownerProcess = Get-Process `
        -Id $listener.OwningProcess `
        -ErrorAction Stop

    if ($ownerProcess.Path -ne $packetSail) {
        throw "Port $proxyPort is occupied by another process."
    }

    Write-Host "PacketSail is already running."
}
else {
    Write-Host "Starting PacketSail..."

    $packetProcess = Start-Process `
        -FilePath $packetSail `
        -ArgumentList @(
            "--http-proxy",
            "--no-auto-proxy",
            "--fragment",
            "--fragment-strategy",
            "dual-split"
        ) `
        -WorkingDirectory (Split-Path -Parent $packetSail) `
        -PassThru

    # Wait for the proxy to become available.
    $ready = $false

    for ($i = 0; $i -lt 40; $i++) {
        if ($packetProcess.HasExited) {
            throw "PacketSail exited before becoming ready."
        }

        $listener = Get-NetTCPConnection `
            -LocalAddress $proxyHost `
            -LocalPort $proxyPort `
            -State Listen `
            -ErrorAction SilentlyContinue |
            Where-Object {
                $_.OwningProcess -eq $packetProcess.Id
            } |
            Select-Object -First 1

        if ($listener) {
            $ready = $true
            break
        }

        Start-Sleep -Milliseconds 250
    }

    if (-not $ready) {
        throw "PacketSail did not become ready."
    }

    Write-Host "PacketSail is ready."
}

# Proxy variables inherited by Discord processes.
$env:HTTP_PROXY = $proxy
$env:HTTPS_PROXY = $proxy
$env:ALL_PROXY = $proxy
$env:NO_PROXY = "localhost,127.0.0.1"

Write-Host "Starting Discord..."

# Launch Discord through its updater.
$global:LASTEXITCODE = $null

& $updater --processStart Discord.exe --process-start-args "--proxy-server=$proxy"

if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {
    throw "Discord launcher exited with code $LASTEXITCODE."
}

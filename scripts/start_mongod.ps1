# Starts the two benchmark mongod instances (auth on; the second with server-side JS disabled).
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\start_mongod.ps1
# Ports can be changed with the environment variables LDF_PORT_JS_ON / LDF_PORT_JS_OFF (also read by src\config.py).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
# MongoDB 8.0 was used for the report; other versions are only a fallback.
$found = @(Get-ChildItem "C:\Program Files\MongoDB\Server\*\bin\mongod.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
if ($found.Count -eq 0) { throw "mongod.exe not found. Install MongoDB Community Server first (see README)." }
$mongod = $found | Where-Object { $_.FullName -like "*\Server\8.0\*" } | Select-Object -First 1
if ($null -eq $mongod) {
    $mongod = $found[0]
    Write-Warning "MongoDB 8.0 not found, using $($mongod.FullName). Results may differ from the report."
}
$portOn  = if ($env:LDF_PORT_JS_ON)  { [int]$env:LDF_PORT_JS_ON }  else { 27027 }
$portOff = if ($env:LDF_PORT_JS_OFF) { [int]$env:LDF_PORT_JS_OFF } else { 27028 }

function Test-Port([int]$Port) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { $c.Connect("127.0.0.1", $Port); return $true } catch { return $false } finally { $c.Close() }
}

$instances = @(@{name="js_on"; port=$portOn; extra=@()}, @{name="js_off"; port=$portOff; extra=@("--noscripting")})
foreach ($inst in $instances) {
    if (Test-Port $inst.port) { throw "Port $($inst.port) is already in use. If the benchmark is still running, stop it with: python src\stop_servers.py" }
}
foreach ($inst in $instances) {
    $db  = Join-Path $root "data\db_$($inst.name)"
    $log = Join-Path $root "data\mongod_$($inst.name).log"
    New-Item -ItemType Directory -Force $db | Out-Null
    $argList = "--dbpath `"$db`" --port $($inst.port) --bind_ip 127.0.0.1 --auth --logpath `"$log`" " + ($inst.extra -join " ")
    $p = Start-Process -FilePath $mongod.FullName -ArgumentList $argList -WindowStyle Hidden -PassThru
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Test-Port $inst.port)) {
        if ($p.HasExited) { throw "mongod ($($inst.name)) stopped during start-up. See $log" }
        if ((Get-Date) -gt $deadline) { throw "mongod ($($inst.name)) did not open port $($inst.port) within 60 s. See $log" }
        Start-Sleep -Milliseconds 300
    }
    Write-Host "started $($inst.name) on port $($inst.port)"
}

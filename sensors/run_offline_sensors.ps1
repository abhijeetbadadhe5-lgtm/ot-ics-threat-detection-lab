<#
.SYNOPSIS
    Run offline Zeek and Suricata analysis against a benign Modbus/TCP PCAP.
.DESCRIPTION
    Executes pinned container images on demand for Zeek (conn.log, modbus.log)
    and Suricata (eve.json) into sensors/native/ without modifying normalized
    or synthetic fixture datasets.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$PcapPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $PcapPath)) {
    Write-Error "PCAP file not found: $PcapPath"
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$NativeZeekDir = Join-Path $RepoRoot "sensors\native\zeek"
$NativeSuricataDir = Join-Path $RepoRoot "sensors\native\suricata"
$SuricataCfg = Join-Path $RepoRoot "sensors\suricata\suricata-offline.yaml"
$SuricataRules = Join-Path $RepoRoot "sensors\suricata\rules"
$ResolvedPcap = (Resolve-Path $PcapPath).Path
$PcapDir = Split-Path -Parent $ResolvedPcap
$PcapFile = Split-Path -Leaf $ResolvedPcap

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker is not installed or not in PATH. Cannot execute pinned Zeek/Suricata containers."
    exit 1
}

New-Item -ItemType Directory -Force -Path $NativeZeekDir | Out-Null
New-Item -ItemType Directory -Force -Path $NativeSuricataDir | Out-Null

# Pinned container tags for reproducible sensor output
$ZeekImage = "zeek/zeek:7.0.5"
$SuricataImage = "jasonish/suricata:7.0.8"

Write-Host "Running Zeek ($ZeekImage) offline on $PcapFile..."
docker run --rm `
    -v "${PcapDir}:/pcap:ro" `
    -v "${NativeZeekDir}:/out" `
    -w /out `
    $ZeekImage zeek -C -r "/pcap/$PcapFile"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Zeek container failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Validating Suricata rule syntax ($SuricataImage)..."
docker run --rm `
    -v "${SuricataCfg}:/etc/suricata/suricata-offline.yaml:ro" `
    -v "${SuricataRules}:/rules:ro" `
    $SuricataImage suricata -T -c /etc/suricata/suricata-offline.yaml
if ($LASTEXITCODE -ne 0) {
    Write-Error "Suricata rule validation failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Running Suricata ($SuricataImage) offline on $PcapFile..."
docker run --rm `
    -v "${PcapDir}:/pcap:ro" `
    -v "${SuricataCfg}:/etc/suricata/suricata-offline.yaml:ro" `
    -v "${SuricataRules}:/rules:ro" `
    -v "${NativeSuricataDir}:/var/log/suricata" `
    $SuricataImage suricata -k none -c /etc/suricata/suricata-offline.yaml -r "/pcap/$PcapFile" -l /var/log/suricata
if ($LASTEXITCODE -ne 0) {
    Write-Error "Suricata offline replay failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Native sensor outputs written to sensors/native/zeek and sensors/native/suricata."

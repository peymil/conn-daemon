# Install connd on Windows from the latest GitHub release, start connd at logon,
# print a pairing code. No admin rights needed.
#
#   irm https://github.com/OWNER/REPO/releases/latest/download/install.ps1 | iex
#   $env:CONN_RELAY = "wss://relay.example.com"; irm …/install.ps1 | iex     register with a relay
param(
  [string]$Relay = $env:CONN_RELAY,
  [string]$Version = "latest",
  [switch]$NoService
)
$ErrorActionPreference = "Stop"
$Repo = if ($env:CONN_REPO) { $env:CONN_REPO } else { "__CONN_REPO__" }
if ($Repo -eq "__CONN_REPO__") { throw "Set `$env:CONN_REPO = 'owner/repo' (this script wasn't stamped by a release)." }

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64" } else { "x86_64" }
if ($arch -ne "x86_64") { Write-Host "No native ARM64 build yet; using x86_64 (runs under emulation)."; $arch = "x86_64" }
$name = "conn-windows-$arch"
$base = if ($Version -eq "latest") { "https://github.com/$Repo/releases/latest/download" } else { "https://github.com/$Repo/releases/download/$Version" }

$tmp = Join-Path $env:TEMP ("conn-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "Downloading $name from $Repo ($Version)..."
  Invoke-WebRequest "$base/$name.zip" -OutFile "$tmp\$name.zip" -UseBasicParsing
  Invoke-WebRequest "$base/SHA256SUMS" -OutFile "$tmp\SHA256SUMS" -UseBasicParsing
  $expected = (Get-Content "$tmp\SHA256SUMS" | Where-Object { $_ -match " $name\.zip$" }) -replace " .*$", ""
  $actual = (Get-FileHash "$tmp\$name.zip" -Algorithm SHA256).Hash.ToLower()
  if (-not $expected -or $expected.ToLower() -ne $actual) { throw "Checksum mismatch for $name.zip; not installing." }

  Expand-Archive "$tmp\$name.zip" -DestinationPath $tmp -Force
  $dest = Join-Path $env:LOCALAPPDATA "Programs\Conn"
  New-Item -ItemType Directory -Path $dest -Force | Out-Null
  # A running connd holds its exe open; stop the logon task first.
  schtasks /End /TN "Conn\connd" 2>$null | Out-Null
  Start-Sleep -Milliseconds 500
  Copy-Item "$tmp\$name\connd.exe" -Destination $dest -Force
  Write-Host "Installed to $dest"

  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not ($userPath -split ";" | Where-Object { $_ -eq $dest })) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dest", "User")
    $env:Path += ";$dest"
    Write-Host "Added $dest to your PATH (new terminals pick it up)."
  }

  if (-not $NoService) {
    $connd = Join-Path $dest "connd.exe"
    if ($Relay) { & $connd service install --relay $Relay } else { & $connd service install }
    for ($i = 0; $i -lt 10; $i++) {
      & $connd pair 2>$null
      if ($LASTEXITCODE -eq 0) { break }
      Start-Sleep -Seconds 1
    }
  } else {
    Write-Host "Start it with: connd serve   (then: connd pair)"
  }
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

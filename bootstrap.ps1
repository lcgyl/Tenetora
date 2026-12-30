#!/usr/bin/env powershell
# Tenetora one-line bootstrap for Windows: powershell -c "irm <this-url> | iex"
#
# Why this file exists:
# Keep this entry ASCII for string-mode execution. Download the installer
# to a file so Windows PowerShell can bind its named parameters normally.
#
# Language / channel rule:
#   TENETORA_LANG=en or -Lang en:          primary channel is GitHub, Gitee is fallback.
#   TENETORA_LANG=zh, -Lang zh, or unset:  primary channel is Gitee, GitHub is fallback.
# Explicit -Lang selects the preferred installer source and is passed to
# the downloaded file. A failed download proceeds to the next source.

$ErrorActionPreference = "Stop"

function ConvertTo-BootstrapParameters([object[]]$Arguments) {
  $valueNames = @('ZipUrl','ReleaseIndexBase','Channel','ZipFile','Sha256','TenetoraHome','SourceDir','Tools','Scope','Path','Lang','Mode','CodexHooks','Progress')
  $switchNames = @('AllowTrackedCodexHooks','PruneShadowed','NoPruneShadowed','NoProgress','Update','Force','DryRun','VerboseOutput','AllowSkillsOnly','RequireFull','NoCli','Json','Help')
  $parameters = @{}
  for ($position = 0; $position -lt $Arguments.Count; $position++) {
    $argument = [string]$Arguments[$position]
    if ($argument -notmatch '^-([A-Za-z][A-Za-z0-9]*):?$') { throw 'Expected a named installer argument.' }
    $parameter = $Matches[1]
    if ($parameter -eq 'Home') { $parameter = 'TenetoraHome' }
    if ($parameters.ContainsKey($parameter)) { throw "Duplicate installer argument: -$parameter." }
    if ($parameter -in $valueNames) {
      $position++
      if ($position -ge $Arguments.Count) { throw "Missing value for installer argument: -$parameter." }
      $parameters[$parameter] = $Arguments[$position]
    } elseif ($parameter -in $switchNames) {
      $parameters[$parameter] = $true
      if ($position + 1 -lt $Arguments.Count -and $Arguments[$position + 1] -is [bool]) {
        $position++
        $parameters[$parameter] = $Arguments[$position]
      }
    } else {
      throw "Unknown installer argument: -$parameter."
    }
  }
  return $parameters
}

$BootstrapParameters = ConvertTo-BootstrapParameters $args
$GiteeUrl = "https://gitee.com/lcgyl/tenetora/raw/main/install.ps1"
$GithubUrl = "https://raw.githubusercontent.com/lcgyl/Tenetora/main/install.ps1"
$BootstrapLang = $env:TENETORA_LANG
if ($BootstrapParameters.ContainsKey('Lang')) {
  $BootstrapLang = $BootstrapParameters['Lang']
}
if ("$BootstrapLang".ToLower() -eq "en") {
  $BootstrapInstallerUrls = @($GithubUrl, $GiteeUrl)
} else {
  $BootstrapInstallerUrls = @($GiteeUrl, $GithubUrl)
}
$BootstrapOverride = @()
if ($env:TENETORA_BOOTSTRAP_INSTALLER_URL) {
  # Test/diagnostic override: candidates (semicolon-separated) tried first,
  # before both canonical endpoints. @() keeps this an array even when the
  # pipeline yields a single element (PowerShell scalar trap).
  $BootstrapOverride = @(@($env:TENETORA_BOOTSTRAP_INSTALLER_URL -split ';') | Where-Object { $_ })
  $BootstrapInstallerUrls = @($BootstrapOverride) + @($BootstrapInstallerUrls)
}
if ($env:TENETORA_BOOTSTRAP_NO_FALLBACK) {
  # Test/diagnostic seam: keep ONLY the override candidates, never the
  # online endpoints. Production paths never set this, so the default still
  # tries Gitee then GitHub.
  $BootstrapInstallerUrls = $BootstrapOverride
}

$BootstrapDir = Join-Path ([IO.Path]::GetTempPath()) ("tenetora-install-" + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $BootstrapDir -Force | Out-Null
$BootstrapTarget = Join-Path $BootstrapDir "install.ps1"

# Every path after the temp dir exists must remove it: total download
# failure, installer throw, installer failure exit code, and success.
$BootstrapExit = 1
try {
  $BootstrapDownloaded = $false
  foreach ($BootstrapUrl in $BootstrapInstallerUrls) {
    try {
      Write-Host "Downloading Tenetora installer from $BootstrapUrl ..."
      # RawContentStream keeps the exact bytes; the file then carries exactly
      # one BOM exactly where the installer build put it.
      $response = Invoke-WebRequest -UseBasicParsing $BootstrapUrl -TimeoutSec 120
      [IO.File]::WriteAllBytes($BootstrapTarget, $response.RawContentStream.ToArray())
      $BootstrapDownloaded = $true
      break
    } catch {
      Write-Host "  download failed: $($_.Exception.Message)"
    }
  }
  if (-not $BootstrapDownloaded) {
    throw "Could not download the Tenetora installer from any known location."
  }

  Write-Host "Running the Tenetora installer ..."
  # install.ps1's early validation failures end in a terminating error
  # (throw), not exit; the catch below turns that into a failure exit so a
  # failed install is never reported as success.
  try {
    & $BootstrapTarget @BootstrapParameters
    $BootstrapExit = $LASTEXITCODE
  } catch {
    Write-Host "installer failed: $($_.Exception.Message)"
    $BootstrapExit = 1
  }
  exit $BootstrapExit
} finally {
  if (Test-Path -LiteralPath $BootstrapDir) {
    Remove-Item -Recurse -Force $BootstrapDir -ErrorAction SilentlyContinue
  }
}

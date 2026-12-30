# ASCII bootstrap for local and HTTPS native runtime inputs.
# Windows PowerShell 5.1 and PowerShell 7 share the same argv and Go core.
[CmdletBinding()]
param(
  [string]$ZipUrl = $env:TENETORA_ZIP_URL,
  [string]$ReleaseIndexBase = $env:TENETORA_RELEASE_INDEX_BASE,
  [ValidateSet("stable", "preview")][string]$Channel = $(if ($env:TENETORA_CHANNEL) { $env:TENETORA_CHANNEL } else { "stable" }),
  [string]$ZipFile = $env:TENETORA_ZIP_FILE,
  [string]$Sha256 = $env:TENETORA_SHA256,
  [Alias("Home")][string]$TenetoraHome = $env:TENETORA_HOME,
  [string]$SourceDir = $env:TENETORA_SOURCE_DIR,
  [string]$Tools = $(if ($env:TENETORA_TOOLS) { $env:TENETORA_TOOLS } else { "auto" }),
  [ValidateSet("global", "project", "both")][string]$Scope = $(if ($env:TENETORA_SCOPE) { $env:TENETORA_SCOPE } else { "global" }),
  [string]$Path = $(if ($env:TENETORA_PATH) { $env:TENETORA_PATH } else { (Get-Location).Path }),
  [ValidateSet("en", "zh")][string]$Lang = $(if ($env:TENETORA_LANG) { $env:TENETORA_LANG } else { "en" }),
  [ValidateSet("auto", "copy", "symlink")][string]$Mode = $(if ($env:TENETORA_MODE) { $env:TENETORA_MODE } else { "auto" }),
  [ValidateSet("auto", "native", "project", "off")][string]$CodexHooks = $(if ($env:TENETORA_CODEX_HOOKS) { $env:TENETORA_CODEX_HOOKS } else { "auto" }),
  [switch]$AllowTrackedCodexHooks, [switch]$PruneShadowed, [switch]$NoPruneShadowed,
  [ValidateSet("auto", "always", "never")][string]$Progress = $(if ($env:TENETORA_PROGRESS) { $env:TENETORA_PROGRESS } else { "auto" }),
  [switch]$NoProgress, [switch]$Update, [switch]$Force, [switch]$DryRun,
  [switch]$VerboseOutput, [switch]$AllowSkillsOnly, [switch]$RequireFull,
  [switch]$NoCli, [switch]$Json, [switch]$Help, [switch]$TakeoverLegacy
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0
$DefaultReleaseIndexBase = "https://r2.lcgylfamily.cn/tenetora"
$script:BootstrapLanguageExplicit = $PSBoundParameters.ContainsKey("Lang")
$script:BootstrapLanguage = $Lang
$script:Zh = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("eyJ0aXRsZSI6IlRlbmV0b3JhIOWOn+eUn+WuieijheWZqCIsInNvdXJjZSI6Iuivt+S9v+eUqCAtU291cmNlRGlyIOacrOacuuWOn+eUn+WAmemAieebruW9leaIliAtWmlwRmlsZSDljp/nlJ8gWklQ77yI5LqM6YCJ5LiA77yJ77yM5bm255SoIC1TaGEyNTYg5o+Q5L6b5bey5qC46aqM55qEIG1hbmlmZXN0Lmpzb24g5pGY6KaB77yM6ICM6Z2eIFpJUCDmkZjopoHjgILlnKjnur/ojrflj5blsJrmnKrov4Hnp7vvvJvkuI3kvJrlm57pgIDliLAgUHl0aG9uL+a6kOeggeWuieijheWMheOAgiIsImhvc3QiOiLmraTlhaXlj6PpnIDopoHljp/nlJ8gV2luZG93cyBQb3dlclNoZWxsIDUuMSDmiJYgUG93ZXJTaGVsbCA344CCIiwic3RhZ2VWZXJpZnkiOiJbMS80XSDmraPlnKjpqozor4Hlubblm7rlrprpooTnvJbor5Hlronoo4XljIXigKbigKYiLCJzdGFnZVBsYW4iOiJbMi80XSDmraPlnKjosIPnlKggR28g5a6J6KOF6aKE5qOA4oCm4oCmIiwic3RhZ2VSdW50aW1lIjoiWzMvNF0g5q2j5Zyo5a6J6KOF5bey5qC46aqM55qE5Y6f55Sf6L+Q6KGM5pe24oCm4oCmIiwic3RhZ2VBcHBseSI6Ils0LzRdIOato+WcqOW6lOeUqOWuieijheWNleWFg+KApuKApiIsImRyeSI6IumihOajgOmAmui/h++8m+acquW6lOeUqOWuieijheWPmOabtOOAgiIsInBhdGgiOiLlt7Llronoo4UgQ0xJIOeahOWujOaVtOi3r+W+hO+8miIsInNoYWRvdyI6IueOsOacieWQjOWQjeWRveS7pOW3suS/neeVme+8m+ivt+S9v+eUqOS4iumdoueahOWujOaVtOi3r+W+hOOAgiIsImZhaWx1cmUiOiLlronoo4XlpLHotKXvvJoiLCJ1bnN1cHBvcnRlZCI6IuatpOWuieijheadpea6kOWwmuacqui/geenu+WIsCBHbyDojrflj5blmajvvJvor7fkvb/nlKjlt7LmnoTlu7rnmoTmnKzlnLDlgJnpgInjgIIiLCJub0NsaSI6Ii1Ob0NsaSDku4XnpoHnlKjlvZPliY3kvJror50gUEFUSCDmm53pnLLvvJvljp/nlJ/ov5DooYzml7bku43mmK/lrr/kuLvpm4bmiJDnmoTlv4XopoHnu4Tku7bjgIIiLCJkZXZlbG9wZXJTb3VyY2UiOiLoi6Xkvb/nlKjmnKrmnoTlu7rnmoTmo4Dlh7rmiJbmupDnoIEgWklQ77yM6K+35YWI6Kej5Y6LIFpJUO+8iOWmgumAgueUqO+8ie+8jOWGjeWcqOa6kOeggeebruW9leaJp+ihjCBweSAtMyBzY3JpcHRzL3BhY2thZ2UtZ28tY2FuZGlkYXRlLnB5IC0tZ28gPEdvIDEuMjcuNCBnby5leGU+IC0tb3V0cHV0IDzmlrDnm67lvZU+44CC5a6J6KOF5pe255SoIC1Tb3VyY2VEaXIg5oyH5ZCR6L6T5Ye655uu5b2V77yM5bm255SoIC1TaGEyNTYg5Lyg5YWlIG1hbmlmZXN0X3NoYTI1NuOAgiJ9")) | ConvertFrom-Json

function Get-BootstrapText([string]$Key, [string]$English) {
  if ($script:BootstrapLanguage -eq "zh") { return [string]$script:Zh.$Key }
  return $English
}
function Write-BootstrapStage([string]$Key, [string]$English) {
  if (-not $Json) { Write-Host (Get-BootstrapText $Key $English) }
}
function Write-BootstrapUtf8([string]$Text, [bool]$ErrorStream) {
  $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
  $stream = if ($ErrorStream) { [Console]::OpenStandardError() } else { [Console]::OpenStandardOutput() }
  $stream.Write($bytes, 0, $bytes.Length)
  $stream.Flush()
}
function Get-BootstrapSha256([byte[]]$Bytes) {
  $hash = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($hash.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant() }
  finally { $hash.Dispose() }
}
function Read-BootstrapBytes([IO.Stream]$Stream, [long]$Limit) {
  if ($Stream.Length -gt $Limit) { throw "Prebuilt input exceeds its declared size bound." }
  $memory = New-Object IO.MemoryStream
  try {
    $Stream.Position = 0
    $buffer = New-Object byte[] 65536
    $total = 0L
    while (($n = $Stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
      $total += $n
      if ($total -gt $Limit) { throw "Prebuilt input exceeds its size bound." }
      $memory.Write($buffer, 0, $n)
    }
    return ,$memory.ToArray()
  } finally { $memory.Dispose() }
}
function Assert-BootstrapPath([string]$Name, [bool]$Directory) {
  $full = [IO.Path]::GetFullPath($Name)
  $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
  if ($Directory -ne [bool]$item.PSIsContainer) { throw "Input kind does not match the local bundle contract." }
  $part = $item
  while ($null -ne $part) {
    if (($part.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Redirected bundle paths are not accepted." }
    if ($part -is [IO.DirectoryInfo]) { $part = $part.Parent } else { $part = $part.Directory }
  }
  return $full
}
# Validate strict JSON grammar before the host JSON converter. PowerShell 7
# accepts comments/trailing commas; those cannot authorize candidate execution.
function Skip-BootstrapJsonWhitespace($State) {
  while ($State.Index -lt $State.Text.Length -and @([char]32,[char]9,[char]10,[char]13) -ccontains $State.Text[$State.Index]) { $State.Index++ }
}
function Read-BootstrapJsonString($State) {
  if ($State.Index -ge $State.Text.Length -or $State.Text[$State.Index] -ne [char]34) { throw "Strict JSON expected a string." }
  $State.Index++
  while ($State.Index -lt $State.Text.Length) {
    $c = $State.Text[$State.Index]
    $State.Index++
    if ($c -eq [char]34) { return }
    if ([int]$c -lt 32) { throw "Strict JSON string contains an unescaped control character." }
    if ($c -eq [char]92) {
      if ($State.Index -ge $State.Text.Length) { throw "Strict JSON string has an incomplete escape." }
      $escape = $State.Text[$State.Index]
      $State.Index++
      if ($escape -eq [char]117) {
        if ($State.Index -gt $State.Text.Length - 4 -or $State.Text.Substring($State.Index,4) -cnotmatch '^[0-9a-fA-F]{4}$') { throw "Strict JSON unicode escape is invalid." }
        $State.Index += 4
      } elseif (@([char]34,[char]92,[char]47,[char]98,[char]102,[char]110,[char]114,[char]116) -cnotcontains $escape) {
        throw "Strict JSON string escape is invalid."
      }
    }
  }
  throw "Strict JSON string is unterminated."
}
function Read-BootstrapJsonValue($State) {
  Skip-BootstrapJsonWhitespace $State
  if ($State.Index -ge $State.Text.Length -or $State.Depth -ge 16 -or $State.Nodes -ge 256) { throw "Strict JSON is incomplete or exceeds its bounded structure." }
  $State.Nodes++
  $c = $State.Text[$State.Index]
  if ($c -eq [char]34) { Read-BootstrapJsonString $State; return }
  if ($c -eq [char]123 -or $c -eq [char]91) {
    $object = $c -eq [char]123
    $close = if ($object) { [char]125 } else { [char]93 }
    $State.Index++; $State.Depth++
    try {
      Skip-BootstrapJsonWhitespace $State
      if ($State.Index -lt $State.Text.Length -and $State.Text[$State.Index] -eq $close) { $State.Index++; return }
      while ($true) {
        if ($object) {
          Read-BootstrapJsonString $State
          Skip-BootstrapJsonWhitespace $State
          if ($State.Index -ge $State.Text.Length -or $State.Text[$State.Index] -ne [char]58) { throw "Strict JSON object member requires a colon." }
          $State.Index++
        }
        Read-BootstrapJsonValue $State
        Skip-BootstrapJsonWhitespace $State
        if ($State.Index -ge $State.Text.Length) { throw "Strict JSON container is unterminated." }
        if ($State.Text[$State.Index] -eq $close) { $State.Index++; return }
        if ($State.Text[$State.Index] -ne [char]44) { throw "Strict JSON container requires a comma or its closing token." }
        $State.Index++
        Skip-BootstrapJsonWhitespace $State
        # The next iteration must read a member/value; a close after a comma
        # is deliberately rejected rather than accepted by ConvertFrom-Json.
      }
    } finally { $State.Depth-- }
  }
  foreach ($literal in @('true','false','null')) {
    if ($State.Text.Length - $State.Index -ge $literal.Length -and $State.Text.Substring($State.Index,$literal.Length) -ceq $literal) { $State.Index += $literal.Length; return }
  }
  $remaining = $State.Text.Substring($State.Index)
  $number = [regex]::Match($remaining, '\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
  if (-not $number.Success) { throw "Strict JSON value is invalid." }
  $State.Index += $number.Length
}
function Assert-BootstrapStrictJson([string]$Text) {
  $state = [pscustomobject]@{Text=$Text;Index=0;Depth=0;Nodes=0}
  Read-BootstrapJsonValue $state
  Skip-BootstrapJsonWhitespace $state
  if ($state.Index -ne $Text.Length) { throw "Strict JSON contains trailing or invalid tokens." }
}
# The converter also merges duplicate/case-only names on 5.1. After grammar
# validation, retain the manifest's exact literal member-name inventory.
function Assert-BootstrapManifestKeys([string]$Text) {
  Assert-BootstrapJsonKeys $Text @("format", "version", "os", "arch", "source_sha256", "platform_resource_sha256", "files", "bin/tenetora.exe", "sha256", "size", "mode")
}
function Assert-BootstrapJsonKeys([string]$Text, [string[]]$Expected) {
  $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  for ($i = 0; $i -lt $Text.Length; $i++) {
    if ($Text[$i] -ne [char]34) { continue }
    $start = ++$i
    $escaped = $false
    while ($i -lt $Text.Length -and $Text[$i] -ne [char]34) {
      if ($Text[$i] -eq [char]92) { $escaped = $true; $i++ }
      $i++
    }
    if ($i -ge $Text.Length) { throw "Unterminated manifest string." }
    $name = $Text.Substring($start, $i - $start)
    $next = $i + 1
    while ($next -lt $Text.Length -and [char]::IsWhiteSpace($Text[$next])) { $next++ }
    if ($next -lt $Text.Length -and $Text[$next] -eq [char]58) {
      if ($escaped -or -not ($Expected -ccontains $name) -or -not $seen.Add($name)) { throw "Ambiguous or unexpected JSON member." }
    }
  }
  if ($seen.Count -ne $Expected.Count) { throw "Native JSON record is incomplete." }
}
function Select-BootstrapSource([System.Collections.IDictionary]$Bound, [System.Collections.IDictionary]$Values, [string]$DefaultIndex) {
  $keys = @("SourceDir", "ZipFile", "ZipUrl", "ReleaseIndexBase")
  $selected = @($keys | Where-Object { $Bound.ContainsKey($_) })
  if ($selected.Count -eq 0) {
    $selected = @($keys | Where-Object { -not [string]::IsNullOrEmpty($Values[$_]) })
  }
  if ($selected.Count -eq 0 -and $DefaultIndex) {
    return [pscustomobject]@{ Kind="ReleaseIndexBase"; Value=$DefaultIndex }
  }
  if ($selected.Count -ne 1 -or [string]::IsNullOrWhiteSpace($Values[$selected[0]])) {
    throw "Select exactly one complete native source: -SourceDir, -ZipFile, -ZipUrl or -ReleaseIndexBase."
  }
  return [pscustomobject]@{ Kind=$selected[0]; Value=$Values[$selected[0]] }
}
function Get-BootstrapHttpsUri([string]$Text, [bool]$IndexBase = $false) {
  $uri = $null
  if ($Text.Length -gt 4096 -or $Text -cnotmatch '\A(?i:https)://[!-~]+\z' -or
      $Text -match '[\\?#]|%[01][0-9a-f]|%7f|%c2%[89][0-9a-f]|%(?![0-9a-f]{2})' -or
      -not [Uri]::TryCreate($Text,[UriKind]::Absolute,[ref]$uri) -or
      $uri.Scheme -cne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Port -lt 1) {
    throw "Native download requires an absolute HTTPS URL without credentials, query, fragment or controls."
  }
  if ($IndexBase -and ($Text -cnotmatch '\A(?i:https)://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~-]+)*/?\z' -or
      $Text -match '/\.{1,2}(?:/|\z)')) {
    throw "Native release index requires a canonical HTTPS base."
  }
  return $uri
}
function Invoke-BootstrapHttpBytes($Client, [string]$Url, [long]$Limit, [Threading.CancellationToken]$Cancellation) {
  $uri = Get-BootstrapHttpsUri $Url
  for ($hop = 0; $hop -le 4; $hop++) {
    $response = $null
    $stream = $null
    $memory = $null
    try {
      try {
        $response = $Client.GetAsync($uri,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$Cancellation).GetAwaiter().GetResult()
      } catch { throw "Native HTTPS transfer failed or timed out." }
      $status = [int]$response.StatusCode
      if ($status -in @(301,302,303,307,308)) {
        if ($hop -eq 4 -or $null -eq $response.Headers.Location) { throw "Native HTTPS redirect limit or target is invalid." }
        $target = $response.Headers.Location
        $redirect = if ($target.IsAbsoluteUri) { $target.OriginalString } else {
          # Inspect raw delimiters before Uri resolves and normalizes a relative target.
          if ($target.OriginalString -match '[^!-~]|[\\?#]') { throw "Native HTTPS redirect target is invalid." }
          ([Uri]::new($uri,$target)).AbsoluteUri
        }
        $uri = Get-BootstrapHttpsUri $redirect
        continue
      }
      if ($status -ne 200) { throw "Native HTTPS download returned HTTP $status." }
      $length = $response.Content.Headers.ContentLength
      if ($length -gt $Limit -or @($response.Content.Headers.ContentEncoding).Count -gt 0) {
        throw "Native HTTPS body exceeds its size bound or uses unsupported encoding."
      }
      $memory = New-Object IO.MemoryStream
      $buffer = New-Object byte[] 65536
      try {
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        do {
          $size = [int][Math]::Min($buffer.Length, $Limit + 1 - $memory.Length)
          $pendingRead = $stream.ReadAsync($buffer,0,$size,$Cancellation)
          # Framework streams may ignore cancellation until an outstanding
          # read returns. Bound the caller and dispose the response on expiry.
          $pendingRead.Wait($Cancellation)
          $read = $pendingRead.GetAwaiter().GetResult()
          $memory.Write($buffer,0,$read)
        } while ($read -gt 0 -and $memory.Length -le $Limit)
      } catch { throw "Native HTTPS body is incomplete or its transfer timed out." }
      if ($memory.Length -eq 0 -or $memory.Length -gt $Limit -or
          ($null -ne $length -and $memory.Length -ne $length)) { throw "Native HTTPS body length is invalid." }
      return ,$memory.ToArray()
    } finally {
      if ($null -ne $stream) { $stream.Dispose() }
      if ($null -ne $memory) { $memory.Dispose() }
      if ($null -ne $response) { $response.Dispose() }
    }
  }
}
function Read-BootstrapReleaseRecord([byte[]]$Raw, [string]$Channel, [string]$Architecture, [string]$Version = "") {
  $descriptor = $Version -ne ""
  $keys = @('format','channel','version')
  if ($descriptor) { $keys += @('os','arch','manifest_sha256','zip_sha256','zip_size','zip_key') }
  $text = [Text.UTF8Encoding]::new($false,$true).GetString($Raw)
  Assert-BootstrapStrictJson $text
  Assert-BootstrapJsonKeys $text $keys
  $record = ConvertFrom-Json -InputObject $text -ErrorAction Stop
  if ($record -isnot [pscustomobject] -or @($record.PSObject.Properties).Count -ne $keys.Count) { throw "Native release metadata must be a flat record." }
  foreach ($key in $keys) {
    if ($key -ne 'zip_size' -and $record.$key -isnot [string]) { throw "Native release metadata string fields must be JSON strings." }
  }
  $pattern = if ($Channel -ceq 'stable') { '\A[0-9]+\.[0-9]+\.[0-9]+\z' } else { '\A[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]*[1-9][0-9]*\z' }
  if ($record.channel -cne $Channel -or $record.version.Length -gt 150 -or $record.version -cnotmatch $pattern) {
    throw "Native release metadata channel or version is invalid."
  }
  if (-not $descriptor) {
    if ($record.format -cne 'tenetora-native-channel-v1') { throw "Native channel pointer format is invalid." }
  } elseif ($record.format -cne 'tenetora-native-release-v1' -or $record.version -cne $Version -or
      $record.os -cne 'windows' -or $record.arch -cne $Architecture -or
      $record.manifest_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $record.zip_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
      ($record.zip_size -isnot [int] -and $record.zip_size -isnot [long]) -or $record.zip_size -lt 1 -or
      $record.zip_size -gt 67108864 -or $record.zip_key -cne "tenetora-$Version-windows-$Architecture.zip") {
    throw "Native release descriptor identity or ZIP metadata is invalid."
  }
  return $record
}
function Get-BootstrapOnlineCandidate($Source, [string]$Channel, [string]$Architecture, [string]$ExpectedSha) {
  Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
  $handler = [Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $handler.AutomaticDecompression = [Net.DecompressionMethods]::None
  $handler.UseCookies = $false
  $client = [Net.Http.HttpClient]::new($handler)
  $deadline = [Threading.CancellationTokenSource]::new(90000)
  try {
    $client.DefaultRequestHeaders.UserAgent.ParseAdd("Tenetora-Upgrader/1")
    $descriptorRaw = $null
    $url = $Source.Value
    $limit = 67108864
    if ($Source.Kind -ceq 'ReleaseIndexBase') {
      $null = Get-BootstrapHttpsUri $url $true
      $base = $url.TrimEnd('/')
      $pointer = Read-BootstrapReleaseRecord (Invoke-BootstrapHttpBytes $client "$base/$Channel/latest.json" 4096 $deadline.Token) $Channel $Architecture
      $versionBase = "$base/$Channel/$($pointer.version)"
      $descriptorRaw = Invoke-BootstrapHttpBytes $client "$versionBase/windows-$Architecture.json" 4096 $deadline.Token
      $descriptor = Read-BootstrapReleaseRecord $descriptorRaw $Channel $Architecture $pointer.version
      if ($ExpectedSha -and $ExpectedSha -cne $descriptor.manifest_sha256) { throw "Release descriptor differs from the independent manifest SHA256." }
      $ExpectedSha = $descriptor.manifest_sha256
      $limit = $descriptor.zip_size
      $url = "$versionBase/$($descriptor.zip_key)"
    }
    $raw = Invoke-BootstrapHttpBytes $client $url $limit $deadline.Token
    if ($null -ne $descriptorRaw -and
        ($raw.Length -ne $descriptor.zip_size -or (Get-BootstrapSha256 $raw) -cne $descriptor.zip_sha256)) {
      throw "Release ZIP size or SHA256 differs from the selected descriptor."
    }
    $version = if ($null -ne $descriptorRaw) { $descriptor.version } else { "" }
    return [pscustomobject]@{ Candidate=(Read-BootstrapZipCandidate $raw $ExpectedSha); ExpectedSha=$ExpectedSha; Descriptor=$descriptorRaw; Version=$version }
  } finally {
    $deadline.Dispose()
    $client.Dispose()
  }
}
function Get-BootstrapArchitecture {
  $runtimeInfo = 'System.Runtime.InteropServices.RuntimeInformation' -as [type]
  if ($null -ne $runtimeInfo) {
    $arch = [string]$runtimeInfo::OSArchitecture
  } else {
    $arch = [Environment]::GetEnvironmentVariable("PROCESSOR_ARCHITEW6432", "Process")
    if (-not $arch) { $arch = [Environment]::GetEnvironmentVariable("PROCESSOR_ARCHITECTURE", "Process") }
  }
  switch ($arch.ToUpperInvariant()) {
    "X64" { return "amd64" }
    "AMD64" { return "amd64" }
    "ARM64" { return "arm64" }
    default { throw "This Windows OS architecture has no supported native artifact." }
  }
}
function Get-BootstrapBundle([string]$Directory, [string]$ExpectedSha, [string]$Architecture) {
  if ($ExpectedSha -cnotmatch '^[0-9a-f]{64}$') { throw "An explicit verified manifest SHA256 is required." }
  $root = Assert-BootstrapPath $Directory $true
  $entries = @(Get-ChildItem -LiteralPath $root -Force)
  if ($entries.Count -ne 2 -or @($entries | Where-Object { $_.Name -cnotin @("manifest.json", "bin") }).Count -ne 0) { throw "Unexpected native bundle entry." }
  $bin = Assert-BootstrapPath ([IO.Path]::Combine($root, "bin")) $true
  $files = @(Get-ChildItem -LiteralPath $bin -Force)
  if ($files.Count -ne 1 -or $files[0].Name -cne "tenetora.exe" -or $files[0].PSIsContainer) { throw "The bundle must contain only bin/tenetora.exe." }
  $manifestPath = Assert-BootstrapPath ([IO.Path]::Combine($root, "manifest.json")) $false
  $exePath = Assert-BootstrapPath ([IO.Path]::Combine($bin, "tenetora.exe")) $false
  $manifestStream = [IO.File]::Open($manifestPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
  $binaryStream = $null
  try {
    $manifestBytes = Read-BootstrapBytes $manifestStream 1048576
    if ((Get-BootstrapSha256 $manifestBytes) -cne $ExpectedSha) { throw "Manifest SHA256 does not match the selected source." }
    $utf8 = New-Object Text.UTF8Encoding($false, $true)
    $text = $utf8.GetString($manifestBytes)
    Assert-BootstrapStrictJson $text
    Assert-BootstrapManifestKeys $text
    $m = $text | ConvertFrom-Json -ErrorAction Stop
    if ($m -isnot [pscustomobject] -or $m.files -isnot [pscustomobject]) { throw "Native manifest must contain exact object records." }
    foreach ($key in @("format", "version", "os", "arch", "source_sha256", "platform_resource_sha256")) {
      if ($m.$key -isnot [string]) { throw "Native manifest string fields must be JSON strings." }
    }
    if ($m.format -cne "tenetora-native-runtime-v1" -or $m.os -cne "windows" -or $m.arch -cne $Architecture -or $m.version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$' -or $m.source_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $m.platform_resource_sha256 -cnotmatch '^[0-9a-f]{64}$') { throw "Native bundle identity/platform is invalid." }
    if (@($m.PSObject.Properties).Count -ne 7 -or @($m.files.PSObject.Properties).Count -ne 1) { throw "Native manifest structure is invalid." }
    $f = $m.files.'bin/tenetora.exe'
    if ($f -isnot [pscustomobject] -or $f.sha256 -isnot [string] -or ($f.size -isnot [int] -and $f.size -isnot [long]) -or ($f.mode -isnot [int] -and $f.mode -isnot [long])) { throw "Native executable metadata must use exact JSON string/integer types." }
    if (@($f.PSObject.Properties).Count -ne 3 -or $f.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $f.mode -is [string] -or $f.mode -ne 448 -or $f.size -is [string] -or $f.size -le 0 -or $f.size -gt 67108864 -or [math]::Floor($f.size) -ne $f.size) { throw "Native executable metadata is invalid." }
    $binaryStream = [IO.File]::Open($exePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
    $binaryBytes = Read-BootstrapBytes $binaryStream 67108864
    if ($binaryBytes.Length -ne $f.size -or (Get-BootstrapSha256 $binaryBytes) -cne $f.sha256) { throw "Native executable does not match the verified manifest." }
    if ($binaryBytes.Length -lt 90 -or $binaryBytes[0] -ne 77 -or $binaryBytes[1] -ne 90) { throw "Native executable is not PE." }
    $offset = [BitConverter]::ToInt32($binaryBytes, 60)
    $machine = if ($Architecture -eq "amd64") { 34404 } else { 43620 }
    if ($offset -lt 64 -or $offset -gt $binaryBytes.Length - 26 -or $binaryBytes[$offset] -ne 80 -or $binaryBytes[$offset+1] -ne 69 -or $binaryBytes[$offset+2] -ne 0 -or $binaryBytes[$offset+3] -ne 0 -or [BitConverter]::ToUInt16($binaryBytes, $offset+4) -ne $machine -or [BitConverter]::ToUInt16($binaryBytes, $offset+24) -ne 523) { throw "Native executable architecture/header is invalid." }
    return [pscustomobject]@{ Manifest = $m; ManifestBytes = $manifestBytes; BinaryBytes = $binaryBytes; Source = $root; ExpectedSha = $ExpectedSha }
  } finally {
    if ($null -ne $binaryStream) { $binaryStream.Dispose() }
    $manifestStream.Dispose()
  }
}
# Bound central metadata before .NET allocates an entry inventory. This is a
# materialization resource gate, not the authoritative Go container validator.
function Assert-BootstrapZipMetadata([byte[]]$Raw) {
  $footer = -1
  for ($i = $Raw.Length - 22; $i -ge 0 -and $i -ge $Raw.Length - 22 - 65535; $i--) {
    if ($Raw[$i] -eq 80 -and $Raw[$i+1] -eq 75 -and $Raw[$i+2] -eq 5 -and $Raw[$i+3] -eq 6 -and $i + 22 + [BitConverter]::ToUInt16($Raw,$i+20) -eq $Raw.Length) { $footer = $i; break }
  }
  if ($footer -lt 0) { throw "Native ZIP has no exact bounded footer." }
  $count = [BitConverter]::ToUInt16($Raw,$footer+10)
  $size = [long][BitConverter]::ToUInt32($Raw,$footer+12)
  $offset = [long][BitConverter]::ToUInt32($Raw,$footer+16)
  if ($count -lt 2 -or $count -gt 3 -or [BitConverter]::ToUInt16($Raw,$footer+4) -ne 0 -or [BitConverter]::ToUInt16($Raw,$footer+6) -ne 0 -or [BitConverter]::ToUInt16($Raw,$footer+8) -ne $count -or $offset + $size -ne $footer) { throw "Native ZIP inventory/footer is unsupported." }
  $position = $offset
  for ($n = 0; $n -lt $count; $n++) {
    if ($position -gt $footer - 46 -or [BitConverter]::ToUInt32($Raw,[int]$position) -ne 33639248) { throw "Native ZIP central metadata is invalid." }
    $position += 46L + [BitConverter]::ToUInt16($Raw,[int]$position+28) + [BitConverter]::ToUInt16($Raw,[int]$position+30) + [BitConverter]::ToUInt16($Raw,[int]$position+32)
    if ($position -gt $footer) { throw "Native ZIP central metadata exceeds its bound." }
  }
  if ($position -ne $footer) { throw "Native ZIP entry inventory exceeds its bound." }
}
function Read-BootstrapZipEntry($Entry, [long]$Limit) {
  if ($Entry.Length -gt $Limit -or $Entry.CompressedLength -gt 67108864) { throw "Native ZIP member exceeds its size bound." }
  $stream = $Entry.Open()
  $memory = New-Object IO.MemoryStream
  try {
    $buffer = New-Object byte[] 65536
    $total = 0L
    while (($n = $stream.Read($buffer,0,$buffer.Length)) -gt 0) {
      $total += $n
      if ($total -gt $Limit) { throw "Native ZIP member expansion exceeds its bound." }
      $memory.Write($buffer,0,$n)
    }
    if ($total -ne $Entry.Length) { throw "Native ZIP member was truncated." }
    return ,$memory.ToArray()
  } finally { $memory.Dispose(); $stream.Dispose() }
}
function Get-BootstrapZipCandidate([string]$File, [string]$ExpectedSha) {
  if ($ExpectedSha -cnotmatch '^[0-9a-f]{64}$') { throw "An explicit verified manifest SHA256 is required; this is not a ZIP digest." }
  $name = Assert-BootstrapPath $File $false
  $inputStream = [IO.File]::Open($name,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try {
    $candidate = Read-BootstrapZipCandidate (Read-BootstrapBytes $inputStream 67108864) $ExpectedSha
    $candidate | Add-Member NoteProperty InputStream $inputStream
    return $candidate
  } catch {
    $inputStream.Dispose()
    throw
  }
}
function Read-BootstrapZipCandidate([byte[]]$Raw, [string]$ExpectedSha) {
  if ($ExpectedSha -cnotmatch '\A[0-9a-f]{64}\z') { throw "An explicit verified manifest SHA256 is required." }
  $memory = $null; $archive = $null
  try {
    Assert-BootstrapZipMetadata $Raw
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    $memory = New-Object IO.MemoryStream -ArgumentList (,$Raw)
    $archive = New-Object IO.Compression.ZipArchive -ArgumentList @($memory,[IO.Compression.ZipArchiveMode]::Read,$true)
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $manifestBytes = $null; $binaryBytes = $null
    foreach ($entry in $archive.Entries) {
      if (-not $seen.Add($entry.FullName)) { throw "Native ZIP contains duplicate entries." }
      switch -CaseSensitive ($entry.FullName) {
        'manifest.json' { $manifestBytes = Read-BootstrapZipEntry $entry 1048576 }
        'bin/tenetora.exe' { $binaryBytes = Read-BootstrapZipEntry $entry 67108864 }
        'bin/' { if ($entry.Length -ne 0) { throw "Native ZIP directory entry is not empty." } }
        default { throw "Native ZIP contains an unexpected path." }
      }
    }
    if ($null -eq $manifestBytes -or $null -eq $binaryBytes -or (Get-BootstrapSha256 $manifestBytes) -cne $ExpectedSha) { throw "Native ZIP manifest identity/inventory does not match the selected source." }
    # Archive entry names are inventory keys only, NEVER filesystem destinations.
    return [pscustomobject]@{ManifestBytes=$manifestBytes;BinaryBytes=$binaryBytes;ZipBytes=$Raw}
  } finally {
    if ($null -ne $archive) { $archive.Dispose() }
    if ($null -ne $memory) { $memory.Dispose() }
  }
}
function ConvertTo-BootstrapWindowsArgument([string]$Value) {
  if ($Value.IndexOf([char]0) -ge 0) { throw "Native arguments cannot contain NUL." }
  $builder = New-Object Text.StringBuilder
  [void]$builder.Append([char]34)
  $slashes = 0
  foreach ($c in $Value.ToCharArray()) {
    if ($c -eq [char]92) { $slashes++; continue }
    if ($c -eq [char]34) {
      [void]$builder.Append(('\' * ($slashes * 2 + 1)))
      [void]$builder.Append([char]34)
    } else {
      [void]$builder.Append(('\' * $slashes))
      [void]$builder.Append($c)
    }
    $slashes = 0
  }
  [void]$builder.Append(('\' * ($slashes * 2)))
  [void]$builder.Append([char]34)
  return $builder.ToString()
}
function Invoke-BootstrapNative([string]$Executable, [string[]]$Arguments, [string]$RuntimeHome, [string]$Project, [scriptblock]$ProcessFactory) {
  $quoted = @($Arguments | ForEach-Object { ConvertTo-BootstrapWindowsArgument $_ }) -join ' '
  if ($quoted.Length -gt 30000) { throw "Native argv exceeds the supported Windows command-line bound." }
  $start = New-Object Diagnostics.ProcessStartInfo
  $start.FileName = $Executable
  $start.Arguments = $quoted
  $start.WorkingDirectory = $Project
  $start.UseShellExecute = $false
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $start.CreateNoWindow = $true
  $start.StandardOutputEncoding = New-Object Text.UTF8Encoding($false)
  $start.StandardErrorEncoding = New-Object Text.UTF8Encoding($false)
  $start.EnvironmentVariables["TENETORA_HOME"] = $RuntimeHome
  $start.EnvironmentVariables["TENETORA_LANG"] = $script:BootstrapLanguage
  [void]$start.EnvironmentVariables.Remove("TENETORA_BOOTSTRAP_KEEP_CURRENT")
  [void]$start.EnvironmentVariables.Remove("TENETORA_BOOTSTRAP_RUNTIME_LOG")
  [void]$start.EnvironmentVariables.Remove("TENETORA_BOOTSTRAP_LOG")
  if ($Arguments -cnotcontains "--dry-run") {
    if ($Arguments[0] -ceq "setup" -and $Arguments -ccontains "--runtime-only") {
      $start.EnvironmentVariables["TENETORA_BOOTSTRAP_KEEP_CURRENT"] = "1"
      $start.EnvironmentVariables["TENETORA_BOOTSTRAP_RUNTIME_LOG"] = "1"
    } elseif ($Arguments[0] -ceq "install" -and $Arguments -cnotcontains "--fresh-machine-probe") {
      $start.EnvironmentVariables["TENETORA_BOOTSTRAP_LOG"] = "1"
    }
  }
  [void]$start.EnvironmentVariables.Remove("TENETORA_BOOTSTRAP_SAVE_INSTALL_LANGUAGE")
  if ($script:BootstrapLanguageExplicit -and $Arguments[0] -ceq "setup" -and
      $Arguments -ccontains "--configure-path" -and $Arguments -ccontains "--lang") {
    $start.EnvironmentVariables["TENETORA_BOOTSTRAP_SAVE_INSTALL_LANGUAGE"] = "1"
  }
  # A private factory is a same-function test carrier, never an environment or
  # installer argument. Production constructs the ordinary .NET Process.
  $process = if ($null -ne $ProcessFactory) { & $ProcessFactory } else { New-Object Diagnostics.Process }
  $result = [pscustomobject]@{ExitCode=1;Stdout="";Stderr="";StartAttempted=$false;Started=$false;TerminationConfirmed=$true;TransportError="";ClosureError=""}
  $stdoutTask = $null; $stderrTask = $null
  try {
    $process.StartInfo = $start
    $result.StartAttempted = $true
    $result.TerminationConfirmed = $false
    if (-not $process.Start()) {
      # Start returning false confirms there is no process attached.
      $result.TerminationConfirmed = $true
      throw "Native process did not start."
    }
    $result.Started = $true
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    if (-not $process.HasExited) { throw "Native wait returned without confirmed exit." }
    $result.TerminationConfirmed = $true
    $result.ExitCode = $process.ExitCode
    $result.Stdout = $stdoutTask.Result
    $result.Stderr = $stderrTask.Result
  } catch {
    $result.TransportError = $_.Exception.Message
  } finally {
    if ($result.StartAttempted -and -not $result.TerminationConfirmed) {
      try {
        if ($process.HasExited) { $result.TerminationConfirmed = $true }
        else {
          $process.Kill()
          $process.WaitForExit()
          if (-not $process.HasExited) { throw "Native termination remains unconfirmed." }
          $result.TerminationConfirmed = $true
        }
      } catch {
        $result.ClosureError = $_.Exception.Message
      }
    }
    # Only consume completed output tasks. An unknown writer must not turn a
    # successful-looking JSON response into cleanup permission or block here.
    foreach ($pair in @(@('Stdout',$stdoutTask),@('Stderr',$stderrTask))) {
      if ($null -ne $pair[1] -and $pair[1].IsCompleted) {
        try { $result.($pair[0]) = [string]$pair[1].Result }
        catch { $result.TransportError += "; " + $_.Exception.Message }
      }
    }
    try { $process.Dispose() }
    catch { $result.TransportError += "; " + $_.Exception.Message }
  }
  if ($result.TransportError -or -not $result.TerminationConfirmed) { $result.ExitCode = 1 }
  return $result
}
function Invoke-BootstrapOwned([string]$Executable, [string[]]$Arguments, [string]$RuntimeHome, [string]$Project, [object]$VerifiedStage = $null) {
  if ($null -ne $VerifiedStage) { $VerifiedStage.VerifyExecutable() }
  $result = Invoke-BootstrapNative $Executable $Arguments $RuntimeHome $Project
  if ($result.PSObject.Properties.Name -cnotcontains 'TerminationConfirmed' -or -not $result.TerminationConfirmed) {
    # Sticky scene-level fact: later success/JSON cannot erase an earlier
    # unknown native writer. The main finally may close handles only.
    $script:BootstrapTerminationConfirmed = $false
    $script:BootstrapNativeResult = $result
  }
  if ($result.Stderr) {
    try { Write-BootstrapUtf8 $result.Stderr $true } catch { }
  }
  if (-not $script:BootstrapTerminationConfirmed) {
    $failure = New-Object Exception("Native process termination is not confirmed; private bootstrap scene retained.")
    $failure.Data["NativeResult"] = $result
    throw $failure
  }
  return $result
}
function New-BootstrapPrivateStage {
  if (-not ('TenetoraBootstrap.NativeStage' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
namespace TenetoraBootstrap {
 public sealed class NativeStage : IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct UNICODE { public ushort length, maximum; public IntPtr buffer; }
  [StructLayout(LayoutKind.Sequential)] struct OA { public int length; public IntPtr root, name; public uint attributes; public IntPtr descriptor, qos; }
  [StructLayout(LayoutKind.Sequential)] struct IOSB { public IntPtr status; public UIntPtr information; }
  [StructLayout(LayoutKind.Sequential)] struct ID { public ulong volume, low, high; }
  [StructLayout(LayoutKind.Sequential)] struct TAG { public uint attributes, tag; }
  [StructLayout(LayoutKind.Sequential)] struct DISPOSITION { public uint flags; }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string value, uint rev, out IntPtr result, out uint bytes);
  [DllImport("ntdll.dll")] static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref OA attrs, out IOSB io, IntPtr allocation, uint attributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
  [DllImport("ntdll.dll")] static extern uint RtlNtStatusToDosError(int status);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr attrs, uint disposition, uint flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)] static extern SafeFileHandle ReOpenFile(SafeFileHandle original, uint access, uint share, uint flags);
  [DllImport("advapi32.dll", SetLastError=true)] static extern uint GetSecurityInfo(SafeFileHandle handle, uint kind, uint information, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr descriptor, uint revision, uint information, out IntPtr text, out uint size);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int kind, out ID value, uint size);
  [DllImport("kernel32.dll", EntryPoint="GetFileInformationByHandleEx", SetLastError=true)] static extern bool GetTag(SafeFileHandle h, int kind, out TAG value, uint size);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h, int kind, ref DISPOSITION value, uint size);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr value);
  readonly Dictionary<string,SafeFileHandle> dirs = new Dictionary<string,SafeFileHandle>(StringComparer.OrdinalIgnoreCase);
  readonly Dictionary<string,SafeFileHandle> files = new Dictionary<string,SafeFileHandle>(StringComparer.OrdinalIgnoreCase);
  readonly Dictionary<string,ID> identities = new Dictionary<string,ID>(StringComparer.OrdinalIgnoreCase);
  readonly Dictionary<string,string> security = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
  readonly Dictionary<string,byte[]> hashes = new Dictionary<string,byte[]>(StringComparer.OrdinalIgnoreCase);
  public readonly string Path;
  string executable;
  SafeFileHandle protectedExe;
  ID protectedID;
  byte[] executableHash;
  bool closed;
  static ID Identity(SafeFileHandle handle, bool directory) {
   ID id; TAG tag;
   if (!GetFileInformationByHandleEx(handle,18,out id,24) || !GetTag(handle,9,out tag,8)) throw new Win32Exception();
   if ((tag.attributes & 0x400)!=0 || ((tag.attributes & 0x10)!=0)!=directory) throw new IOException("Redirected temporary input.");
   return id;
  }
  static bool Same(ID a, ID b) { return a.volume==b.volume && a.low==b.low && a.high==b.high; }
  static string SecurityState(SafeFileHandle handle) {
   IntPtr owner,group,dacl,sacl,descriptor;
   uint status=GetSecurityInfo(handle,1,5,out owner,out group,out dacl,out sacl,out descriptor);
   if(status!=0) throw new Win32Exception((int)status);
   IntPtr text=IntPtr.Zero;uint size;
   try {
    if(dacl==IntPtr.Zero || !ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor,1,5,out text,out size)) throw new IOException("Original stage private security descriptor is unavailable.");
    return Marshal.PtrToStringUni(text);
   } finally { if(text!=IntPtr.Zero)LocalFree(text);if(descriptor!=IntPtr.Zero)LocalFree(descriptor); }
  }
  static void MarkDelete(SafeFileHandle handle) {
   // Retire this original link immediately. Legacy delete-pending can leave
   // an already-closed child name visible until another reader releases it,
   // making the original parent appear nonempty. Native POSIX disposition
   // keeps handle identity and does not reopen/delete a directory by name.
   DISPOSITION d=new DISPOSITION(); d.flags=0x1|0x2;
   if (!SetFileInformationByHandle(handle,21,ref d,(uint)Marshal.SizeOf(typeof(DISPOSITION)))) throw new Win32Exception(); // FileDispositionInfoEx
  }
  void CreateDirectory(string name) {
   // FILE_CREATE returns the original exclusive directory object and private
   // security descriptor in one native operation. Existing names are refused.
   string absolute=System.IO.Path.GetFullPath(name);
   if (absolute.StartsWith(@"\\") || absolute.Length>16000) throw new IOException("Unsupported temporary parent path.");
   string native=@"\??\"+absolute;
   IntPtr sd; uint size;
   string sid=WindowsIdentity.GetCurrent().User.Value;
   if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;OICI;FA;;;"+sid+")",1,out sd,out size)) throw new Win32Exception();
   IntPtr text=IntPtr.Zero, descriptor=IntPtr.Zero;
   SafeFileHandle h=null;
   try {
    text=Marshal.StringToHGlobalUni(native);
    UNICODE u=new UNICODE(); u.length=checked((ushort)(native.Length*2)); u.maximum=u.length; u.buffer=text;
    descriptor=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE))); Marshal.StructureToPtr(u,descriptor,false);
    OA oa=new OA();oa.length=Marshal.SizeOf(typeof(OA));oa.name=descriptor;oa.attributes=0x1040;oa.descriptor=sd;
    IOSB io;int status=NtCreateFile(out h,0x00130081,ref oa,out io,IntPtr.Zero,0x10,3,2,0x00200021,IntPtr.Zero,0);
    if (status<0 || h==null || h.IsInvalid) throw new Win32Exception((int)RtlNtStatusToDosError(status));
    ID id=Identity(h,true); dirs.Add(name,h); identities.Add(name,id);security.Add(name,SecurityState(h));h=null;
   } finally {
    if(h!=null)h.Dispose();if(descriptor!=IntPtr.Zero)Marshal.FreeHGlobal(descriptor);if(text!=IntPtr.Zero)Marshal.FreeHGlobal(text);LocalFree(sd);
   }
  }
  public NativeStage() {
   Path=System.IO.Path.Combine(System.IO.Path.GetTempPath(),"tenetora-bootstrap-"+Guid.NewGuid().ToString("N"));
   executable=System.IO.Path.Combine(Path,"bin\\tenetora.exe");
   try { CreateDirectory(Path); CreateDirectory(System.IO.Path.Combine(Path,"bin")); }
   catch { Dispose(); throw; }
  }
  static bool ValidateInputName(string relative) {
   return relative=="manifest.json" || relative=="bin\\tenetora.exe" || relative=="source.zip" || relative=="descriptor.json";
  }
  public void Add(string relative, byte[] bytes) {
   if (closed || !ValidateInputName(relative)) throw new IOException("Unexpected stage input.");
   Check(); string name=System.IO.Path.Combine(Path,relative);
   // Hashes are revalidated after this writer closes and a read-only native
   // selection denies further writes/deletion. No mutable source is executed.
   SafeFileHandle h;
   string createdSecurity;
   {
    // Retain the original creation while the writer is still alive. This
    // read handle allows that writer to finish, but denies namespace deletion.
    // Protection is later narrowed through ReOpenFile on this exact object.
    using (FileStream writer=new FileStream(name,FileMode.CreateNew,FileAccess.Write,FileShare.Read)) {
     writer.Write(bytes,0,bytes.Length); writer.Flush(true);
     ID original=Identity(writer.SafeFileHandle,false);
     createdSecurity=SecurityState(writer.SafeFileHandle);
     h=CreateFileW(name,0x80000080,3,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
     if(h.IsInvalid) { int code=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(code); }
     if(!Same(original,Identity(h,false))) { h.Dispose();throw new IOException("Original bootstrap executable changed while sealing."); }
     using(SHA256 sha=SHA256.Create()) {
      byte[] hash=sha.ComputeHash(bytes);hashes.Add(name,hash);
      if(relative=="bin\\tenetora.exe") executableHash=hash;
     }
    }
   }
   // Keep the raw native handle only. Wrapping it in FileStream would re-open
   // the underlying handle with FileShare.Read and hide the broader sharing
   // the sealed input needs while the native installer re-reads it.
   try {
    if(SecurityState(h)!=createdSecurity) throw new IOException("Original bootstrap input DACL changed while sealing.");
    files.Add(name,h); identities.Add(name,Identity(h,false));security.Add(name,createdSecurity);
   }
   catch { h.Dispose(); throw; }
   Check();
  }
  public void Check() {
   if (closed) throw new ObjectDisposedException("NativeStage");
   foreach (KeyValuePair<string,SafeFileHandle> p in dirs) {
    if(SecurityState(p.Value)!=security[p.Key]) throw new IOException("Original stage directory DACL or owner changed.");
    using (SafeFileHandle named=CreateFileW(p.Key,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)) {
     if (named.IsInvalid || !Same(identities[p.Key],Identity(p.Value,true)) || !Same(identities[p.Key],Identity(named,true))) throw new IOException("Original stage directory changed.");
    }
   }
   foreach (KeyValuePair<string,SafeFileHandle> p in files) {
    if(SecurityState(p.Value)!=security[p.Key]) throw new IOException("Original sealed stage file DACL or owner changed.");
    using (SafeFileHandle named=CreateFileW(p.Key,0x80,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)) {
     if (named.IsInvalid || !Same(identities[p.Key],Identity(p.Value,false)) || !Same(identities[p.Key],Identity(named,false))) throw new IOException("Original sealed stage file changed.");
    }
   }
  }
  // Release the archive/descriptor read handles so the native installer can
  // re-open the identical sealed bytes. The executable handle is NOT released:
  // it is later re-opened with sharing that denies DELETE so the verified image
  // cannot be replaced or unlinked before execution.
  public void ReleaseForNativeRead() {
   Check();
   foreach (KeyValuePair<string,SafeFileHandle> p in new List<KeyValuePair<string,SafeFileHandle>>(files)) {
    if (p.Key == executable) continue;
    p.Value.Dispose();
    files.Remove(p.Key);
   }
   Check();
  }
  // Narrow sharing on the retained original before releasing its old handle.
  // Deny both WRITE and DELETE through the complete native process-start/run
  // boundary. Hash through that protected handle, never a new path selection.
  public void ProtectExecutable() {
   Check();
   SafeFileHandle previous;
   if(protectedExe!=null) { VerifyExecutable();return; }
   if(!files.TryGetValue(executable,out previous) || executableHash==null) throw new IOException("Original bootstrap executable selection is absent.");
   SafeFileHandle held=ReOpenFile(previous,0x80000080,1,0x00200000);
   if (held.IsInvalid) { int code=Marshal.GetLastWin32Error(); held.Dispose(); throw new IOException("Verified bootstrap executable could not be retained (win32="+code+")."); }
   try {
    ID current=Identity(held,false);
    if(!Same(current,identities[executable]) || !ExecutableBytesMatch(held)) throw new IOException("Verified bootstrap executable identity or bytes changed before protection.");
    protectedExe=held;protectedID=current;
    previous.Dispose();files.Remove(executable);
   } catch { held.Dispose();throw; }
  }
  bool ExecutableBytesMatch(SafeFileHandle held) {
   return BytesMatch(held,executableHash);
  }
  static bool BytesMatch(SafeFileHandle held, byte[] expected) {
   // The alias does not own the retained native handle. FileStream may close
   // only this wrapper; protection remains live until Cleanup/Dispose.
   using(SafeFileHandle alias=new SafeFileHandle(held.DangerousGetHandle(),false))
   using(FileStream reader=new FileStream(alias,FileAccess.Read))
   using(SHA256 sha=SHA256.Create()) {
    reader.Position=0;
    byte[] actual=sha.ComputeHash(reader);
    GC.KeepAlive(held);
    if(expected==null || actual.Length!=expected.Length) return false;
    for(int index=0;index<actual.Length;index++) if(actual[index]!=expected[index]) return false;
    return true;
   }
  }
  // Launch-boundary proof: the retained handle, the current name and the
  // recorded identity must all agree immediately before and after the child
  // runs. Without this, releasing protection would leave only a path to trust.
  public void VerifyExecutable() {
   Check();
   if (protectedExe==null || protectedExe.IsInvalid || protectedExe.IsClosed) throw new IOException("Verified bootstrap executable protection was lost.");
   if (!Same(protectedID,Identity(protectedExe,false)) || SecurityState(protectedExe)!=security[executable] || !ExecutableBytesMatch(protectedExe)) throw new IOException("Verified bootstrap executable handle identity, DACL or bytes changed.");
   using (SafeFileHandle named=CreateFileW(executable,0x80,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)) {
    if (named.IsInvalid || !Same(protectedID,Identity(named,false))) throw new IOException("Verified bootstrap executable name now resolves to a different object.");
   }
  }
  public void Cleanup() {
   if (closed) return;
   Check();
   // Reject a foreign scene before consuming any original input. Inventory
   // is exact, including the bin directory, and no unknown subtree is walked.
   CheckInventory();
   if(protectedExe!=null) { VerifyExecutable();protectedExe.Dispose();protectedExe=null; }
   foreach(SafeFileHandle file in files.Values) file.Dispose();
   files.Clear();
   List<SafeFileHandle> selected=new List<SafeFileHandle>();
   try {
    // Every loss of a file handle is followed by native identity, original
    // DACL, bytes and original parent/inventory checks before deletion. A
    // failed reselection preserves the scene; no recursive pathname fallback.
    foreach(KeyValuePair<string,byte[]> input in hashes) {
     Check();CheckInventory();
     SafeFileHandle file=CreateFileW(input.Key,0x80030080,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
     if(file.IsInvalid) { int code=Marshal.GetLastWin32Error();file.Dispose();throw new Win32Exception(code); }
     selected.Add(file);
     if(!Same(identities[input.Key],Identity(file,false)) || SecurityState(file)!=security[input.Key] || !BytesMatch(file,input.Value)) throw new IOException("Original bootstrap cleanup input changed; scene retained.");
    }
    Check();CheckInventory();
    foreach(SafeFileHandle file in selected) MarkDelete(file);
   } finally { foreach(SafeFileHandle file in selected)file.Dispose(); }
   // Delete only the retained original directories. Native disposition
   // refuses a late entry; it cannot recursively consume foreign descendants.
   string bin=System.IO.Path.Combine(Path,"bin");
   Check();MarkDelete(dirs[bin]);dirs[bin].Dispose();dirs.Remove(bin);
   Check();MarkDelete(dirs[Path]);dirs[Path].Dispose();dirs.Remove(Path);
   closed=true;
  }
  void CheckInventory() {
   string bin=System.IO.Path.Combine(Path,"bin");
   HashSet<string> actual=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(string directory in new string[]{Path,bin}) {
    foreach(string entry in Directory.GetFileSystemEntries(directory)) {
     if(!identities.ContainsKey(entry) || (entry!=bin && !hashes.ContainsKey(entry)) || !actual.Add(entry)) throw new IOException("Foreign bootstrap inventory; entire scene retained.");
    }
   }
   if(actual.Count!=hashes.Count+1 || !actual.Contains(bin)) throw new IOException("Original bootstrap inventory changed; scene retained.");
   Check();
  }
  public void Dispose() {
   if (protectedExe != null) { try { protectedExe.Dispose(); } catch { } protectedExe=null; }
   if (!closed) { foreach (SafeFileHandle f in files.Values) f.Dispose(); foreach (SafeFileHandle d in dirs.Values) d.Dispose(); closed=true; }
  }
 }
}
'@ -ErrorAction Stop
  }
  return New-Object TenetoraBootstrap.NativeStage
}
function Get-BootstrapInstallArguments([bool]$Plan) {
  $action = if ($Update) { "update" } else { "install" }
  $nativeArguments = @($action, "--tools", $Tools, "--scope", $Scope, "--path", $Path, "--mode", $Mode, "--codex-hooks", $CodexHooks, "--progress", $Progress, "--json")
  if ($Plan) { $nativeArguments += "--dry-run" }
  if ($Force) { $nativeArguments += "--force" }
  if ($TakeoverLegacy) { $nativeArguments += "--takeover-legacy" }
  if ($TakeoverLegacy -and -not $RequireFull) { $nativeArguments += "--allow-skills-only" }
  if ($AllowSkillsOnly) { $nativeArguments += "--allow-skills-only" }
  if ($RequireFull) { $nativeArguments += "--require-full" }
  if ($AllowTrackedCodexHooks) { $nativeArguments += "--allow-tracked-codex-hooks" }
  if ($PruneShadowed) { $nativeArguments += "--prune-shadowed" }
  if ($NoPruneShadowed) { $nativeArguments += "--no-prune-shadowed" }
  if ($NoProgress) { $nativeArguments += "--no-progress" }
  if ($VerboseOutput) { $nativeArguments += "--verbose" }
  return ,$nativeArguments
}
function Write-BootstrapNativeResult($Result) {
  # Defer the final result until owned private-scene cleanup is known.
  $script:BootstrapNativeResult = $Result
}
function Test-BootstrapMachineResult($Result) {
  return ($Result.PSObject.Properties.Name -ccontains 'format' -and $Result.format -ceq 'tenetora-go-install-machine-v1')
}
function Assert-BootstrapInstallation($Result) {
  $commitField = if (Test-BootstrapMachineResult $Result) { 'committed' } else { 'operation_committed' }
  if ($Result.PSObject.Properties.Name -cnotcontains $commitField -or -not $Result.$commitField -or
      $Result.PSObject.Properties.Name -cnotcontains 'durable' -or -not $Result.durable) {
    throw 'Go installation did not confirm a committed durable result.'
  }
}

if ($Help) {
  Write-Output "install.ps1 (-SourceDir <native-bundle> | -ZipFile <native.zip> | -ZipUrl <https-url> | -ReleaseIndexBase <https-base>) [-Channel stable|preview] [-Sha256 <verified-manifest-sha256>] [-TenetoraHome <home>] [-Tools <tools>] [-Scope global|project|both] [-Mode auto|copy|symlink] [-Lang en|zh] [-DryRun] [-Update] [-Json]"
  Write-Output "A bundle, local ZIP, or direct ZIP URL requires a verified manifest SHA256. An HTTPS index supplies the release descriptor and defaults to stable. The verified Go CLI validates the sealed inputs before target writes. -NoCli skips PATH configuration."
  exit 0
}
$stage = $null
$heldFiles = @()
$zipInput = $null
$stagePath = ""
$exitCode = 1
$script:BootstrapNativeResult = $null
$script:BootstrapInstallationResult = $null
$script:BootstrapPathResult = $null
$script:BootstrapDomainPhase = "source"
$script:BootstrapPathRequested = $false
$script:BootstrapTerminationConfirmed = $true
$bootstrapError = ""
$cleanupError = ""
try {
  if ($AllowSkillsOnly -and $RequireFull -or $PruneShadowed -and $NoPruneShadowed) { throw "Conflicting installation policies." }
  $source = Select-BootstrapSource $PSBoundParameters @{SourceDir=$SourceDir;ZipFile=$ZipFile;ZipUrl=$ZipUrl;ReleaseIndexBase=$ReleaseIndexBase} $DefaultReleaseIndexBase
  if ($source.Kind -cne 'ReleaseIndexBase' -and ($PSBoundParameters.ContainsKey('Channel') -or $env:TENETORA_CHANNEL)) {
    throw "Channel selection requires a native release index."
  }
  if (($source.Kind -cne 'ReleaseIndexBase' -or $Sha256 -or $PSBoundParameters.ContainsKey('Sha256')) -and
      $Sha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw "An explicit verified manifest SHA256 is required." }
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw (Get-BootstrapText "host" "This entry requires native Windows PowerShell 5.1 or PowerShell 7.") }
  $Path = Assert-BootstrapPath $Path $true
  if (-not $TenetoraHome) { $TenetoraHome = [IO.Path]::Combine([Environment]::GetFolderPath("UserProfile"), ".tenetora") }
  $TenetoraHome = [IO.Path]::GetFullPath($TenetoraHome)
  if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($TenetoraHome)) -PathType Container)) { throw "Runtime home parent must already exist." }
  Write-BootstrapStage "stageVerify" "[1/4] Verifying and sealing the prebuilt bundle..."
  $architecture = Get-BootstrapArchitecture
  $descriptorRaw = $null
  if ($source.Kind -cin @('ZipFile','SourceDir')) {
    try {
      if ($source.Kind -ceq 'ZipFile') {
        $zipInput = Get-BootstrapZipCandidate $source.Value $Sha256
        $heldFiles += $zipInput.InputStream
        $candidate = $zipInput
      } else {
        $candidate = Get-BootstrapBundle $source.Value $Sha256 $architecture
      }
    } catch {
      $reason = $_.Exception.Message
      if ($reason -cnotin @('Unexpected native bundle entry.', 'The bundle must contain only bin/tenetora.exe.',
          'Native ZIP inventory/footer is unsupported.', 'Native ZIP contains an unexpected path.')) { throw }
      $buildHint = 'For an unbuilt checkout or source archive, unpack it if needed and run py -3 scripts/package-go-candidate.py --go <Go 1.27.4 go.exe> --output <new directory> from the checkout. Then pass the output and its manifest_sha256 with -SourceDir and -Sha256.'
      throw ($reason + ' ' + (Get-BootstrapText 'developerSource' $buildHint))
    }
  } else {
    $online = Get-BootstrapOnlineCandidate $source $Channel $architecture $Sha256
    $zipInput = $online.Candidate
    $candidate = $zipInput
    $Sha256 = $online.ExpectedSha
    $descriptorRaw = $online.Descriptor
  }
  $stage = New-BootstrapPrivateStage
  $stagePath = $stage.Path
  $stage.Add("manifest.json", [byte[]]$candidate.ManifestBytes)
  $stage.Add("bin\tenetora.exe", [byte[]]$candidate.BinaryBytes)
  # Validate the exact two-file private bundle before adding the fixed archive.
  # The original strict manifest/PE verifier is shared with SourceDir unchanged.
  $bundle = Get-BootstrapBundle $stagePath $Sha256 $architecture
  $runtimeSource = @("--source-dir",$stagePath)
  if ($null -ne $zipInput) {
    $stage.Add("source.zip",[byte[]]$zipInput.ZipBytes)
    $runtimeSource = @("--zip-file",[IO.Path]::Combine($stagePath,"source.zip"))
  }
  $setupSource = $runtimeSource
  if ($null -ne $descriptorRaw) {
    if ($bundle.Manifest.version -cne $online.Version) { throw "Native manifest version differs from the selected descriptor." }
    $stage.Add("descriptor.json",[byte[]]$descriptorRaw)
    $setupSource = $runtimeSource + @("--release-descriptor-file",[IO.Path]::Combine($stagePath,"descriptor.json"),"--channel",$Channel)
  }
  $verifiedExe = [IO.Path]::Combine($stagePath, "bin\tenetora.exe")
  $stage.ReleaseForNativeRead()
  $stage.ProtectExecutable()
  $stage.VerifyExecutable()
  $stage.Check()
  # The verified Go candidate applies its ONE authoritative ZIP validator in
  # verify-only mode before plan/runtime/unit/PATH or any target write.
  $sourceCheck = Invoke-BootstrapOwned $verifiedExe (@("setup", "--runtime-only") + $setupSource + @("--home", $TenetoraHome, "--sha256", $Sha256, "--dry-run", "--json")) $TenetoraHome $Path $stage
  if ($sourceCheck.ExitCode -ne 0) {
    $failure = New-Object Exception("Go source verification failed.")
    $failure.Data["NativeResult"] = $sourceCheck
    throw $failure
  }
  $sourceValue = $sourceCheck.Stdout | ConvertFrom-Json -ErrorAction Stop
  if ($sourceValue.status -cne "verified" -or -not $sourceValue.source_verified -or $sourceValue.target_writes -or $sourceValue.target_assessment -cne "not-requested") { throw "Go source verification did not preserve its source-only contract." }
  $freshStatus = 3
  if (-not $DryRun -and -not $Update) {
    $dispatch = Invoke-BootstrapOwned $verifiedExe ((Get-BootstrapInstallArguments $false) + @('--fresh-machine-probe')) $TenetoraHome $Path $stage
    $freshStatus = $dispatch.ExitCode
    if ($freshStatus -notin @(0,3,4)) {
      $failure = New-Object Exception('Native installation dispatch refused the selected scope.')
      $failure.Data['NativeResult'] = $dispatch
      throw $failure
    }
  }
  $plan = $null
  if ($freshStatus -ne 4) {
    Write-BootstrapStage "stagePlan" "[2/4] Running the Go installation preflight..."
    $plan = Invoke-BootstrapOwned $verifiedExe (Get-BootstrapInstallArguments $true) $TenetoraHome $Path $stage
  }
  if ($null -ne $plan -and $plan.ExitCode -ne 0) { Write-BootstrapNativeResult $plan; $exitCode = $plan.ExitCode }
  else {
    if ($null -ne $plan) {
      $planValue = $plan.Stdout | ConvertFrom-Json -ErrorAction Stop
      if (-not $planValue.ready -or -not $planValue.read_only) { throw "Go preflight did not return a ready read-only plan." }
    }
    if ($DryRun) { Write-BootstrapNativeResult $plan; $exitCode = 0 }
    elseif ($freshStatus -in @(0,4)) {
      Write-BootstrapStage 'stageApply' '[4/4] Applying the shared Go installation transaction...'
      $stage.VerifyExecutable()
      $stage.Check()
      $script:BootstrapDomainPhase = 'installation'
      $freshArguments = (Get-BootstrapInstallArguments $false) + $runtimeSource + @('--sha256', $Sha256)
      if ($freshStatus -eq 4 -and $source.Kind -ceq 'ReleaseIndexBase' -and $dispatch.Stdout.Trim() -ceq 'tenetora-fresh-index-recovery-v1') {
        $freshArguments += @('--fresh-recovery-index', $source.Value, '--fresh-recovery-channel', $Channel)
      }
      if ($script:BootstrapLanguageExplicit) { $freshArguments += @('--lang',$Lang) }
      if (-not $NoCli) {
        $script:BootstrapPathRequested = $true
        $freshArguments += '--configure-path'
      }
      $apply = Invoke-BootstrapOwned $verifiedExe $freshArguments $TenetoraHome $Path $stage
      Write-BootstrapNativeResult $apply
      $script:BootstrapInstallationResult = $apply.Stdout | ConvertFrom-Json -ErrorAction Stop
      $exitCode = $apply.ExitCode
      if (-not (Test-BootstrapMachineResult $script:BootstrapInstallationResult)) { throw 'Go did not report a machine installation result.' }
      if ($script:BootstrapInstallationResult.PSObject.Properties.Name -ccontains 'path') {
        $script:BootstrapPathResult = $script:BootstrapInstallationResult.path
      }
      if ($exitCode -eq 0) { Assert-BootstrapInstallation $script:BootstrapInstallationResult }
    }
    else {
      if (-not (Test-Path -LiteralPath $TenetoraHome) -and
          ($Scope -eq 'both' -or $planValue.PSObject.Properties.Name -ccontains 'surface_count' -and $planValue.surface_count -gt 1)) {
        throw 'This selection requires a supported machine plan before creating the runtime.'
      }
      Write-BootstrapStage "stageRuntime" "[3/4] Installing the verified native runtime..."
      $stage.VerifyExecutable()
      $stage.Check()
      $setup = Invoke-BootstrapOwned $verifiedExe (@("setup", "--runtime-only") + $setupSource + @("--home", $TenetoraHome, "--sha256", $Sha256, "--json")) $TenetoraHome $Path $stage
      if ($setup.ExitCode -ne 0) { Write-BootstrapNativeResult $setup; $exitCode = $setup.ExitCode }
      else {
        $installed = [IO.Path]::Combine($TenetoraHome, "bin\tenetora.exe")
        $installedStream = [IO.File]::Open($installed, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
          if ((Get-BootstrapSha256 (Read-BootstrapBytes $installedStream 67108864)) -cne $bundle.Manifest.files.'bin/tenetora.exe'.sha256) { throw "Installed CLI bytes differ from the verified bundle." }
          Write-BootstrapStage "stageApply" "[4/4] Applying the Go installation unit..."
          $script:BootstrapDomainPhase = "installation"
          $installArguments = Get-BootstrapInstallArguments $false
          if ($NoCli -and $script:BootstrapLanguageExplicit -and -not $Update) { $installArguments += @('--lang',$Lang) }
          $apply = Invoke-BootstrapOwned $installed $installArguments $TenetoraHome $Path
          Write-BootstrapNativeResult $apply
          $script:BootstrapInstallationResult = $apply.Stdout | ConvertFrom-Json -ErrorAction Stop
          $exitCode = $apply.ExitCode
          if ($exitCode -eq 0) { Assert-BootstrapInstallation $script:BootstrapInstallationResult }
          if ($exitCode -eq 0 -and -not $NoCli) {
            # PATH remains one Go-owned domain. Keep the verified installed
            # image selection held through this absolute executable invocation.
            $script:BootstrapDomainPhase = "configure-path"
            $script:BootstrapPathRequested = $true
            $pathArguments = @("setup", "--configure-path", "--home", $TenetoraHome, "--json")
            if ($script:BootstrapLanguageExplicit) { $pathArguments += @('--lang',$Lang) }
            $pathApply = Invoke-BootstrapOwned $installed $pathArguments $TenetoraHome $Path
            Write-BootstrapNativeResult $pathApply
            $script:BootstrapPathResult = $pathApply.Stdout | ConvertFrom-Json -ErrorAction Stop
            $exitCode = $pathApply.ExitCode
            if ($exitCode -eq 0 -and ($script:BootstrapPathResult.format -cne "tenetora-cli-path-v1" -or $script:BootstrapPathResult.status -cnotin @("configured", "current") -or -not $script:BootstrapPathResult.durable -or $script:BootstrapPathResult.recovery_required -or $script:BootstrapPathResult.authorization_eligible)) { throw "Go PATH result did not confirm a durable configured/current path." }
          }
        } finally { $installedStream.Dispose() }
      }
    }
    if (-not $DryRun -and $exitCode -eq 0 -and -not $Json) {
      $installed = [IO.Path]::Combine($TenetoraHome, 'bin\tenetora.exe')
      Write-Host ((Get-BootstrapText 'path' 'Installed CLI full path:') + ' ' + $installed)
      if ($NoCli) { Write-Warning (Get-BootstrapText 'noCli' '-NoCli disables command exposure only; host integration still requires the native runtime.') }
      $existing = Get-Command tenetora -ErrorAction SilentlyContinue
      if ($existing -and $existing.Source -ine $installed) { Write-Warning (Get-BootstrapText 'shadow' 'An existing same-name command was preserved; use the full path above.') }
    }
  }
} catch {
  if ($_.Exception.Data.Contains("NativeResult")) {
    $nativeFailure = $_.Exception.Data["NativeResult"]
    Write-BootstrapNativeResult $nativeFailure
    # A transport/closure failure cannot erase already emitted Go domain
    # facts. Preserve a parseable result in its own domain, never as success.
    try {
      $knownDomain = $nativeFailure.Stdout | ConvertFrom-Json -ErrorAction Stop
      if ($script:BootstrapDomainPhase -ceq "installation") {
        $script:BootstrapInstallationResult = $knownDomain
        if ((Test-BootstrapMachineResult $knownDomain) -and $knownDomain.PSObject.Properties.Name -ccontains 'path') { $script:BootstrapPathResult = $knownDomain.path }
      }
      elseif ($script:BootstrapDomainPhase -ceq "configure-path") { $script:BootstrapPathResult = $knownDomain }
    } catch { }
    $exitCode = $nativeFailure.ExitCode
  } else {
    $bootstrapError = $_.Exception.Message
    $exitCode = 1
  }
} finally {
  # Source read selections are closed only after native calls. A failed close
  # keeps the complete scene instead of reporting a nonexistent recovery path.
  foreach ($held in $heldFiles) { try { $held.Dispose() } catch { $cleanupError += "; " + $_.Exception.Message; $exitCode = 1 } }
  if ($null -ne $stage) {
    if (-not $script:BootstrapTerminationConfirmed -or $cleanupError) {
      # Never call Cleanup/MarkDelete with an unconfirmed native writer or an
      # unclosed authored input selection. Close handles and preserve the scene.
      if (-not $script:BootstrapTerminationConfirmed) { $cleanupError = "Native process termination is not confirmed; complete private scene retained." + $cleanupError }
      else { $cleanupError = "Authored input selection closure failed; complete private scene retained." + $cleanupError }
      $exitCode = 1
      try { $stage.Dispose() }
      catch { $cleanupError += "; " + $_.Exception.Message }
    } else {
      try { $stage.Cleanup() }
      catch { $cleanupError = $_.Exception.Message; $exitCode = 1 }
      finally {
        try { $stage.Dispose() }
        catch { $cleanupError += "; " + $_.Exception.Message; $exitCode = 1 }
      }
    }
  }
}
# Emit exactly one final JSON document. Unit commit/durability are immutable
# facts independent of the later PATH result or bootstrap scene cleanup.
if ($null -ne $script:BootstrapInstallationResult) {
  $installation = $script:BootstrapInstallationResult
  $pathResult = $script:BootstrapPathResult
  $isMachine = Test-BootstrapMachineResult $installation
  $status = if ($isMachine) { [string]$installation.result } else { [string]$installation.status }
  $phase = "completed"
  $recovery = $false
  if ($installation.PSObject.Properties.Name -ccontains 'recovery_required') { $recovery = [bool]$installation.recovery_required }
  $installationCommitted = $null; $installationDurable = $null
  $commitField = if ($isMachine) { 'committed' } else { 'operation_committed' }
  if ($installation.PSObject.Properties.Name -ccontains $commitField) { $installationCommitted = [bool]$installation.$commitField }
  if ($installation.PSObject.Properties.Name -ccontains 'durable') { $installationDurable = [bool]$installation.durable }
  $errorText = $bootstrapError
  if ($cleanupError) {
    $phase = if ($script:BootstrapTerminationConfirmed) { "bootstrap-cleanup" } else { "bootstrap-process-closure" }
    $errorText = $cleanupError; $recovery = $true
  } elseif ($exitCode -ne 0) { $phase = $script:BootstrapDomainPhase }
  if ($null -ne $pathResult -and $pathResult.PSObject.Properties.Name -ccontains 'recovery_required' -and $pathResult.recovery_required) { $recovery = $true }
  if ($exitCode -ne 0 -and (-not $isMachine -or $cleanupError)) {
    $status = if ($installationCommitted) { 'PARTIAL' } else { 'error' }
  }
  $aggregate = [ordered]@{
    format="tenetora-windows-bootstrap-v1"; status=$status; phase=$phase
    installation_result=$installation; path_requested=$script:BootstrapPathRequested
    path_result=$pathResult; path_skipped=[bool]$NoCli
    operation_committed=$installationCommitted
    durable=$installationDurable; recovery_required=$recovery
    termination_confirmed=$script:BootstrapTerminationConfirmed; authorization_eligible=$false
  }
  if ($NoCli) { $aggregate['path_skip_reason'] = "NoCli" }
  if ($cleanupError) { $aggregate['recovery_path'] = $stagePath }
  if ($errorText) { $aggregate['error'] = $errorText }
  if ($Json) { Write-BootstrapUtf8 (($aggregate | ConvertTo-Json -Depth 16 -Compress) + "`n") $false }
  else {
    Write-BootstrapUtf8 (($installation | ConvertTo-Json -Depth 12 -Compress) + "`n") $false
    if ($null -ne $pathResult) { Write-BootstrapUtf8 (( $pathResult | ConvertTo-Json -Depth 12 -Compress) + "`n") $false }
    if ($errorText) { Write-BootstrapUtf8 ((Get-BootstrapText "failure" "Installation failed: ") + $errorText + "`n") $true }
    if ($cleanupError) { Write-BootstrapUtf8 ("Private bootstrap scene retained: " + $stagePath + "`n") $true }
  }
} elseif ($cleanupError) {
  $known = $null
  if ($null -ne $script:BootstrapNativeResult) {
    try { $known = $script:BootstrapNativeResult.Stdout | ConvertFrom-Json -ErrorAction Stop } catch { }
  }
  if ($Json) {
    Write-BootstrapUtf8 ((@{ status="error"; phase=$(if($script:BootstrapTerminationConfirmed){"bootstrap-cleanup"}else{"bootstrap-process-closure"}); error=$cleanupError; termination_confirmed=$script:BootstrapTerminationConfirmed; recovery_required=$true; recovery_path=$stagePath; installation_result=$known; authorization_eligible=$false } | ConvertTo-Json -Depth 12 -Compress) + "`n") $false
  } else {
    Write-BootstrapUtf8 ((Get-BootstrapText "failure" "Installation failed: ") + $cleanupError + "`n") $true
    Write-BootstrapUtf8 ("Private bootstrap scene retained: " + $stagePath + "`n") $true
    if ($null -ne $known) { Write-BootstrapUtf8 ("Go result retained: " + ($known | ConvertTo-Json -Depth 12 -Compress) + "`n") $true }
  }
} elseif ($bootstrapError) {
  if ($Json) { Write-BootstrapUtf8 ((@{ status="error"; phase="windows-bootstrap"; error=$bootstrapError; authorization_eligible=$false } | ConvertTo-Json -Compress) + "`n") $false }
  else { Write-BootstrapUtf8 ((Get-BootstrapText "failure" "Installation failed: ") + $bootstrapError + "`n") $true }
} elseif ($null -ne $script:BootstrapNativeResult) {
  if ($script:BootstrapNativeResult.Stdout) { Write-BootstrapUtf8 $script:BootstrapNativeResult.Stdout $false }
}
exit $exitCode

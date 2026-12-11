#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'
$remaining = [System.Collections.Generic.List[string]]::new()
foreach ($arg in $args) { $remaining.Add([string]$arg) }
$workspace = if ($env:FBV3_WORKSPACE) { $env:FBV3_WORKSPACE } else { (Get-Location).Path }
$instance = if ($env:FBV3_INSTANCE) { $env:FBV3_INSTANCE } else { 'fbv3' }
$profile = if ($env:FBV3_RESOURCE_PROFILE) { $env:FBV3_RESOURCE_PROFILE } else { 'auto' }
while ($remaining.Count -gt 0 -and $remaining[0] -in @('--workspace', '--instance', '--profile')) {
    if ($remaining.Count -lt 2) { throw "$($remaining[0]) requires a value" }
    if ($remaining[0] -eq '--workspace') { $workspace = $remaining[1] } elseif ($remaining[0] -eq '--instance') { $instance = $remaining[1] } else { $profile = $remaining[1] }
    $remaining.RemoveRange(0, 2)
}
$action = if ($remaining.Count) { $remaining[0] } else { '--help' }
if ($action -eq 'model') {
    [Console]::Error.WriteLine('FBv3 connects to an existing model service. Use doctor --backend local --local-url URL --local-model ID.')
    exit 2
}
if ($action -in @('--help', '-h', 'help')) {
    @'
FBv3 portable toolbox
Usage: fbv3.ps1 [--workspace DIR] [--instance NAME] [--profile auto|small|standard] COMMAND [ARGS...]

Start here: setup; login codex (or login claude); doctor; scan SOURCE --budget 20
Java/JVM: setup --language jvm; scan SOURCE --language jvm --budget 20
Existing model service: doctor --backend local --local-url URL --local-model ID
Reports: open RUN [--live], dashboard, summary RUN, view RUN, findings REPORT, triage RUN, export RUN, unpack ARCHIVE, verify-report REPORT, reproduce REPORT, sarif RUN
Continue: resume RUN, compare OLD NEW, cancel RUN, recover RUN, collect-crashes RUN, minimize REPORT, verify-fix REPORT, feedback RUN FINDING, sync-feedback RUN, policy --help
Toolbox: start, stop, down, status, logs, shell, engine, import-login

Run COMMAND --help for its complete options. See docs/portable.md for
installation and workspace examples.
'@
    exit 0
}
if ($instance -notmatch '^[a-z0-9][a-z0-9_-]*$') { throw 'Invalid --instance name' }
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) { throw "Workspace is not a directory: $workspace" }
$env:FBV3_WORKSPACE = (Resolve-Path -LiteralPath $workspace).Path
if ($action -eq 'open') {
    if ($remaining.Count -lt 2 -or $remaining[1] -in @('--help', '-h')) {
        Write-Output 'Usage: open RUN [--live|--report] [--print]'
        if ($remaining.Count -lt 2) { exit 2 }; exit 0
    }
    $pageRoot = $remaining[1]
    $pageMode = 'auto'; $pagePrint = $false
    for ($i = 2; $i -lt $remaining.Count; $i++) {
        switch ($remaining[$i]) {
            '--live' { if ($pageMode -ne 'auto') { throw 'Choose either --live or --report.' }; $pageMode = 'live' }
            '--report' { if ($pageMode -ne 'auto') { throw 'Choose either --live or --report.' }; $pageMode = 'report' }
            '--print' { $pagePrint = $true }
            default { throw "Unknown open option: $($remaining[$i])" }
        }
    }
    if (-not [IO.Path]::IsPathRooted($pageRoot)) { $pageRoot = Join-Path $env:FBV3_WORKSPACE $pageRoot }
    if (-not (Test-Path -LiteralPath $pageRoot -PathType Container)) { throw "Saved run directory not found: $pageRoot" }
    $pageRoot = (Resolve-Path -LiteralPath $pageRoot).Path
    $pageNames = if ($pageMode -eq 'live') { @('live.html') } elseif ($pageMode -eq 'report') { @('report.html') } else { @('summary.html', 'report.html', 'live.html') }
    $pagePath = $null
    foreach ($pageName in $pageNames) {
        $candidate = Join-Path $pageRoot $pageName
        if ((Test-Path -LiteralPath $candidate -PathType Leaf) -and -not ((Get-Item -LiteralPath $candidate).Attributes -band [IO.FileAttributes]::ReparsePoint)) { $pagePath = $candidate; break }
    }
    if (-not $pagePath) { throw "No requested HTML page is available in $pageRoot" }
    if ($pagePrint) { Write-Output $pagePath; exit 0 }
    Write-Host "Opening $pagePath"
    Start-Process -FilePath $pagePath
    exit 0
}
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    if (-not $env:FBV3_UID) { $env:FBV3_UID = [string](& id -u) }
    if (-not $env:FBV3_GID) { $env:FBV3_GID = [string](& id -g) }
    if ($env:FBV3_UID -eq '0') { $env:FBV3_UID = '10001' }
    if ($env:FBV3_GID -eq '0') { $env:FBV3_GID = '10001' }
}
if (-not $env:FBV3_IMAGE) { $env:FBV3_IMAGE = 'fbv3-toolbox:local' }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Install Docker Desktop first.' }
& docker compose version | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker Compose v2 is required.' }
$engineOS = & docker info --format '{{.OSType}}'
if ($LASTEXITCODE -ne 0) { throw 'Start Docker Engine or Docker Desktop first.' }
if ($engineOS -ne 'linux') { throw 'FBv3 requires Linux containers. Switch Docker Desktop to Linux-container mode.' }
$compose = @('compose', '--project-name', $instance, '--file', (Join-Path $PSScriptRoot 'compose.yaml'))
function Invoke-Compose([string[]]$Arguments) {
    & docker @compose @Arguments
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
switch ($action) {
    'stop' { Invoke-Compose -Arguments @('stop'); exit 0 }
    'down' { Invoke-Compose -Arguments @('down'); exit 0 }
    'status' { Invoke-Compose -Arguments @('ps'); exit 0 }
    'logs' { $remaining.RemoveAt(0); Invoke-Compose -Arguments (@('logs') + $remaining.ToArray()); exit 0 }
}
if ($profile -notin @('auto', 'small', 'standard')) { throw '--profile must be auto, small, or standard' }
$capacity = (& docker info --format '{{.MemTotal}} {{.NCPU}}') -split ' '
if ($LASTEXITCODE -ne 0 -or $capacity.Count -ne 2 -or $capacity[0] -notmatch '^\d+$' -or $capacity[1] -notmatch '^\d+$' -or [int]$capacity[1] -lt 1) { throw 'Docker did not report valid memory and CPU capacity.' }
$engineMB = [Math]::Floor([double]$capacity[0] / 1048576)
$engineCPUs = [int]$capacity[1]
if ($engineMB -lt 2048) { throw "FBv3 needs at least 2 GiB assigned to Docker; increase Docker's memory allocation." }
$requestedProfile = $profile
if ($profile -eq 'auto') { $profile = if ($engineMB -lt 8192 -or $engineCPUs -lt 2) { 'small' } else { 'standard' } }
$reserveMB = if ($engineMB -lt 4096) { 512 } else { 1024 }
if ($profile -eq 'small') { $defaultMB = 3072; $defaultCPUs = 1; $jobMB = 1024 } else { $defaultMB = 8192; $defaultCPUs = 2; $jobMB = 4096 }
$defaultMB = [Math]::Min($defaultMB, $engineMB - $reserveMB)
$defaultCPUs = [Math]::Min($defaultCPUs, $engineCPUs)
$env:FBV3_RESOURCE_PROFILE = $profile
if (-not $env:FBV3_MEMORY) { $env:FBV3_MEMORY = "${defaultMB}m" }
if (-not $env:FBV3_CPUS) { $env:FBV3_CPUS = [string]$defaultCPUs }
if ($env:FBV3_MEMORY -notmatch '^([0-9]+(?:\.[0-9]+)?)([bkmg]?)$') { throw 'Invalid FBV3_MEMORY.' }
$outerMB = [double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
switch ($Matches[2].ToLowerInvariant()) { 'g' { $outerMB *= 1024 }; 'm' {}; 'k' { $outerMB /= 1024 }; default { $outerMB /= 1048576 } }
$outerMB = [Math]::Floor($outerMB)
if ($outerMB -lt 512) { throw 'FBV3_MEMORY must be at least 512 MiB.' }
$nestedMB = if ($profile -eq 'small') { [Math]::Floor($outerMB / 3) } else { $outerMB - 512 }
$jobMB = [Math]::Min($jobMB, $nestedMB)
if (-not $env:FBV3_DOCKER_MEMORY_MB) { $env:FBV3_DOCKER_MEMORY_MB = [string]$jobMB }
if (-not $env:FBV3_DOCKER_CPUS) { $env:FBV3_DOCKER_CPUS = $env:FBV3_CPUS }
if ($env:FBV3_DOCKER_MEMORY_MB -notmatch '^\d+$' -or [long]$env:FBV3_DOCKER_MEMORY_MB -lt 6) { throw 'Invalid FBV3_DOCKER_MEMORY_MB.' }
$setupMB = if ($env:FBV3_SETUP_MEMORY_MB) { $env:FBV3_SETUP_MEMORY_MB } elseif ($profile -eq 'small') { '1024' } else { '4096' }
if ([string]$setupMB -notmatch '^\d+$' -or [long]$setupMB -lt 6) { throw 'Invalid FBV3_SETUP_MEMORY_MB.' }
$setupMB = [Math]::Min([long]$setupMB, $engineMB - $reserveMB)
if ($env:FBV3_DOCKER_CPUS -notmatch '^[0-9]+(?:\.[0-9]+)?$') { throw 'Invalid FBV3_DOCKER_CPUS.' }
$setupCPU = [double]::Parse($env:FBV3_DOCKER_CPUS, [Globalization.CultureInfo]::InvariantCulture)
if ($setupCPU -lt 0.01) { throw 'Invalid FBV3_DOCKER_CPUS.' }
$setupQuota = [Math]::Ceiling([Math]::Min($setupCPU, $defaultCPUs) * 100000)
$existing = & docker @compose ps -aq toolbox
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($existing) {
    # Legacy native argument passing removes quotes inside Go templates.
    # Read JSON labels without an embedded quoted key, then select it here.
    $previousConsoleEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $labelsJSON = & docker inspect --format '{{json .Config.Labels}}' $existing
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally { [Console]::OutputEncoding = $previousConsoleEncoding }
    $labels = $labelsJSON | ConvertFrom-Json
    $mounted = $labels.'org.fuzzingbrain.workspace'
    if ($mounted -ne $env:FBV3_WORKSPACE) {
        throw "Instance $instance belongs to $mounted. Use that --workspace or choose another --instance."
    }
    if ($action -ne 'setup' -and $labels.'org.fuzzingbrain.resource-profile' -ne $profile -and ($requestedProfile -ne 'auto' -or $profile -eq 'small')) {
        throw "Instance $instance uses a different resource profile. Run --profile $profile setup after its jobs finish, or choose another --instance."
    }
    if ($action -eq 'setup') {
        $running = & docker inspect --format '{{.State.Running}}' $existing
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if ($running -eq 'true') {
            $activeJobs = & docker exec $existing docker ps -q --filter label=fbv3.run
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            if ($activeJobs) { throw "Instance $instance has active FBv3 jobs. Wait for them to finish before setup." }
            $activeCommands = @()
            try { $activeCommands = & docker exec --user fbv3 $existing fbv3-container active-jobs 2>$null } catch { $activeCommands = @() }
            if ($LASTEXITCODE -eq 0 -and $activeCommands) { throw "Instance $instance has active FBv3 jobs: $activeCommands. Wait for them to finish before setup." }
        }
    }
}
& docker image inspect $env:FBV3_IMAGE *> $null
if ($action -eq 'setup' -or $LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine("FBv3 profile: $profile; toolbox $env:FBV3_MEMORY / $env:FBV3_CPUS CPU; jobs $env:FBV3_DOCKER_MEMORY_MB MiB / $env:FBV3_DOCKER_CPUS CPU.")
    $buildHelp = & docker buildx build --help 2>$null
    $buildArgs = @('--platform', 'linux/amd64', '--target', 'toolbox')
    if ($LASTEXITCODE -eq 0 -and ($buildHelp -join "`n") -match '--resource') {
        & docker buildx build --load @buildArgs --resource "memory=${setupMB}m" --resource "memory-swap=${setupMB}m" --resource 'cpu-period=100000' --resource "cpu-quota=$setupQuota" -t $env:FBV3_IMAGE $PSScriptRoot
    } else {
        $previousBuildkit = $env:DOCKER_BUILDKIT
        try {
            $env:DOCKER_BUILDKIT = '0'
            & docker build @buildArgs --memory "${setupMB}m" --memory-swap "${setupMB}m" --cpu-period 100000 --cpu-quota $setupQuota -t $env:FBV3_IMAGE $PSScriptRoot
        } finally { $env:DOCKER_BUILDKIT = $previousBuildkit }
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if ($existing -and $action -ne 'setup') {
    $runningImage = ''; $availableImage = ''
    try { $runningImage = & docker inspect --format '{{.Image}}' $existing 2>$null; if ($LASTEXITCODE -ne 0) { $runningImage = '' } } catch { $runningImage = '' }
    try { $availableImage = & docker image inspect --format '{{.Id}}' $env:FBV3_IMAGE 2>$null; if ($LASTEXITCODE -ne 0) { $availableImage = '' } } catch { $availableImage = '' }
    if ($runningImage -and $availableImage -and $runningImage -ne $availableImage) {
        [Console]::Error.WriteLine("Instance $instance still uses an older toolbox image. Run setup after its jobs finish to apply the available update.")
    }
}
$upArgs = @('up', '--detach', '--wait', '--wait-timeout', '180', '--no-build')
if ($action -ne 'setup') { $upArgs += '--no-recreate' }
Invoke-Compose -Arguments $upArgs
if ($action -eq 'start') { exit 0 }
if ($action -eq 'import-login') {
    if (($remaining.Count -ne 2 -and ($remaining.Count -ne 4 -or $remaining[2] -ne '--from')) -or $remaining[1] -notin @('claude', 'codex')) { throw 'usage: import-login claude|codex [--from FILE]' }
    $backend = $remaining[1]
    $profileRoot = if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') }
    if ($remaining.Count -eq 4) {
        $credential = $remaining[3]
    } elseif ($backend -eq 'codex') {
        $credentialRoot = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $profileRoot '.codex' }
        $credential = Join-Path $credentialRoot 'auth.json'
    } else {
        $credentialRoot = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $profileRoot '.claude' }
        $credential = Join-Path $credentialRoot '.credentials.json'
    }
    if (-not (Test-Path -LiteralPath $credential -PathType Leaf)) { throw "No file-based login found; use login $backend." }
    if ((Get-Item -LiteralPath $credential).Length -gt 1048576) { throw 'Credential file is too large.' }
    $previousEncoding = $OutputEncoding
    try {
        # Windows PowerShell can prepend a BOM to native UTF-8 pipelines.
        # Carry the exact file bytes as ASCII over stdin, never in argv.
        $credentialBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $credential).Path)
        if ($credentialBytes.Length -gt 1048576) { throw 'Credential file is too large.' }
        $OutputEncoding = [System.Text.Encoding]::ASCII
        [Convert]::ToBase64String($credentialBytes) | & docker @compose exec -T --user fbv3 --workdir /workspace toolbox fbv3-container import-login $backend --encoded-stdin
        $result = $LASTEXITCODE
    } finally { $OutputEncoding = $previousEncoding }
    exit $result
}
$execArgs = @('exec')
foreach ($localName in @('FBV3_LOCAL_URL', 'FBV3_LOCAL_MODEL', 'FBV3_LOCAL_API_KEY')) {
    if ([Environment]::GetEnvironmentVariable($localName)) { $execArgs += @('--env', $localName) }
}
if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { $execArgs += '-T' }
if ($action -in @('scan', 'run', 'check', 'triage', 'feedback', 'sync-feedback', 'policy', 'resume')) {
    foreach ($tokenName in @('GH_TOKEN', 'GITHUB_TOKEN')) {
        if ([Environment]::GetEnvironmentVariable($tokenName)) { $execArgs += @('--env', $tokenName) }
    }
}
$env:FBV3_COMMAND_LAUNCHER = $PSCommandPath
$env:FBV3_COMMAND_INSTANCE = $instance
$env:FBV3_COMMAND_PROFILE = $profile
$execArgs += @('--env', 'FBV3_COMMAND_SHELL=powershell', '--env', 'FBV3_COMMAND_LAUNCHER', '--env', 'FBV3_COMMAND_INSTANCE', '--env', 'FBV3_COMMAND_PROFILE', '--user', 'fbv3', '--workdir', '/workspace', 'toolbox', 'fbv3-container')
if (-not $remaining.Count) { $remaining.Add('--help') }
# Windows PowerShell 5.1's native argument binder removes embedded quotes.
# Carry the user's argv as one shell-neutral value and decode it in Python.
$jsonArguments = ConvertTo-Json -Compress -InputObject $remaining.ToArray()
$encodedArguments = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($jsonArguments))
Invoke-Compose -Arguments ($execArgs + @('--encoded-argv', $encodedArguments))

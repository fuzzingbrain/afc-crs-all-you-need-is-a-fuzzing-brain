#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'
$action = if ($args.Count) { $args[0] } else { '--help' }
$extra = if ($args.Count -gt 1) { $args[1..($args.Count - 1)] } else { @() }
function Setting([string]$name, [string]$fallback) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value) { return $value }; return $fallback
}
function ModelRepo {
    if ($env:FBV3_MODEL_REPO) { return $env:FBV3_MODEL_REPO }
    return 'ggml-org/Qwen4-35B-A3B-GGUF:Q4_K_M'
}
function HostMemoryKiB {
    $totalKiB = 0
    try {
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $totalKiB = (Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize
        } elseif (Test-Path -LiteralPath '/proc/meminfo') {
            $line = Get-Content -LiteralPath '/proc/meminfo' | Select-String '^MemTotal:\s+(\d+)'
            $totalKiB = [long]$line.Matches[0].Groups[1].Value
        } else {
            $totalKiB = [long](& sysctl -n hw.memsize) / 1024
        }
    } catch { $totalKiB = 0 }
    return $totalKiB
}
function CheckModelCapacity {
    if (-not $env:FBV3_MODEL_REPO -and (HostMemoryKiB) -lt 50331648) {
        throw 'The default 35B model requires a larger host. Run model info, then explicitly set FBV3_MODEL_REPO to the model you want to evaluate. No smaller model was selected automatically.'
    }
}
switch ($action) {
    'info' {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            & bash (Join-Path $PSScriptRoot 'model.sh') info
            exit $LASTEXITCODE
        }
        $memory = Get-CimInstance Win32_OperatingSystem
        $drive = [System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($HOME))
        Write-Output 'Local model capacity'
        Write-Output ('RAM total: {0:N1} GiB' -f ($memory.TotalVisibleMemorySize / 1048576))
        Write-Output ('RAM available now: {0:N1} GiB' -f ($memory.FreePhysicalMemory / 1048576))
        Write-Output ('Free disk at home: {0:N1} GiB' -f ($drive.AvailableFreeSpace / 1073741824))
        Write-Output ('Selected: ' + (ModelRepo))
        Write-Output 'Analysis quality: not yet qualified against the Claude and Codex reference suite.'
        Write-Output 'Qwen4-35B-A3B Q4_K_M: approximately 33 GB of weights.'
        Write-Output 'Smaller option: ggml-org/Qwen3.5-4B-GGUF:Q4_K_M (approximately 3.1 GB of weights).'
        Write-Output 'Inference also needs context memory. Reserve separate memory for Docker and project builds.'
    }
    'install' {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            & bash (Join-Path $PSScriptRoot 'model.sh') install
        } else {
            & winget install llama.cpp
        }
        exit $LASTEXITCODE
    }
    'serve' {
        CheckModelCapacity
        $binary = Get-Command llama -ErrorAction SilentlyContinue
        if (-not $binary) { throw 'Run .\fbv3.ps1 model install first, then open a new terminal.' }
        Write-Host 'Starting the model on this computer. The first run downloads its weights. Press Ctrl-C to stop.'
        $bind = Setting 'FBV3_MODEL_BIND' '127.0.0.1'
        $port = Setting 'FBV3_MODEL_PORT' '8080'
        Write-Host "API: http://${bind}:${port}/v1"
        & $binary.Source serve -hf (ModelRepo) `
            --host $bind --port $port --ctx-size (Setting 'FBV3_MODEL_CONTEXT' '16384') `
            --parallel 1 --threads (Setting 'FBV3_MODEL_THREADS' ([Math]::Min(8, [Environment]::ProcessorCount).ToString())) --no-mmproj @extra
        exit $LASTEXITCODE
    }
    'pull' {
        CheckModelCapacity
        $binary = Get-Command llama -ErrorAction SilentlyContinue
        if (-not $binary) { throw 'Run .\fbv3.ps1 model install first, then open a new terminal.' }
        & $binary.Source download -hf (ModelRepo) --no-mmproj @extra
        exit $LASTEXITCODE
    }
    'status' {
        $statusHost = Setting 'FBV3_MODEL_BIND' '127.0.0.1'
        if ($statusHost -eq '0.0.0.0') { $statusHost = '127.0.0.1' }
        $url = Setting 'FBV3_LOCAL_URL' ('http://' + $statusHost + ':' + (Setting 'FBV3_MODEL_PORT' '8080') + '/v1')
        Invoke-RestMethod -Uri ($url.TrimEnd('/') + '/models') | ConvertTo-Json -Depth 6
    }
    { $_ -in @('--help', '-h', 'help') } {
        Write-Output 'Usage: fbv3.ps1 model info|install|pull|serve|status'
        Write-Output 'Runs llama.cpp on the host. Stop the foreground server with Ctrl-C.'
        Write-Output 'Settings: FBV3_MODEL_REPO, FBV3_MODEL_BIND, FBV3_MODEL_PORT, FBV3_MODEL_CONTEXT, FBV3_MODEL_THREADS.'
    }
    default { throw "Unknown model command: $action" }
}

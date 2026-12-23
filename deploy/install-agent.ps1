# Install, update or remove the Outpost agent on this Windows machine. Served by the
# Outpost gateway at @GATEWAY@, which fills in its address and the SHA-256 of each
# bundle. Copy the command from the admin page (Server card) into PowerShell opened
# with "Run as administrator". Or download it, read it, then run it:
#
#   Invoke-WebRequest @GATEWAY@/install-agent.ps1 -UseBasicParsing -OutFile install-agent.ps1
#   notepad install-agent.ps1
#   powershell -ExecutionPolicy Bypass -File install-agent.ps1 -Code <one-time code>
#
# Windows 10 / Server 2016 or newer, x64 or arm64.
#
#   -Code <code>          enrol with this one-time code from the admin page (first install, or with -Replace)
#   -PasskeyUser <name>   require a passkey for approvals here, and print a one-time code for that Outpost user
#   -Scope <paths>        what the agent may reach (comma-separated; default: every fixed drive)
#   -Workspace <folder>   the first working folder (default: C:\outpost)
#   -Replace              enrol again with -Code, replacing this machine's identity
#   -Uninstall            stop and remove the agent (keeps its data; add -Purge to delete it)
#
# Run the same command again to update: the settings, data and enrolment stay.
# The agent runs as a scheduled task (SYSTEM): it starts with Windows, before anyone signs
# in, and is started again within a minute if it ever stops. Everything is inside a function
# called on the last line, so a download cut off halfway runs nothing.
param(
  [string]$Code = '',
  [string]$PasskeyUser = '',
  [string]$Scope = '',
  [string]$Workspace = '',
  [switch]$Replace,
  [switch]$Uninstall,
  [switch]$Purge
)

function Install-OutpostAgent {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  # Its own modules first: started from PowerShell 7, Windows PowerShell finds that one's and can't load them.
  $env:PSModulePath = "$PSHOME\Modules;$env:PSModulePath"
  $Gateway = '@GATEWAY@'
  $Version = '@VERSION@'
  $Bundles = @{
    AMD64 = @{ File = '@FILE_WIN_X64@'; Sha = '@SHA_WIN_X64@' }
    ARM64 = @{ File = '@FILE_WIN_ARM64@'; Sha = '@SHA_WIN_ARM64@' }
  }

  $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
  $Base = Join-Path $programFiles 'Outpost'
  $App = Join-Path $Base 'agent'
  $Bin = Join-Path $Base 'bin'
  $Data = Join-Path $env:ProgramData 'Outpost'
  $EnvFile = Join-Path $Data 'agent.env'
  $ServiceEnv = Join-Path $Data 'service.env'
  $Log = Join-Path $Data 'logs\agent.log'
  $TaskName = 'Outpost Agent'
  $Node = Join-Path $App 'node\node.exe'
  $Main = Join-Path $App 'apps\agent\dist\main.js'

  function Write-Step($text) { Write-Host "`n== $text" }
  function Write-Note($text) { Write-Host "   $text" }

  function Stop-OutpostAgent {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
      # Disabled first: otherwise its every-minute check would start it again.
      Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
      Stop-ScheduledTask -TaskName $TaskName
    }
    for ($i = 0; $i -lt 20; $i++) {
      $left = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith("$App\", 'OrdinalIgnoreCase') })
      if (-not $left.Count) { return }
      $left | Stop-Process -Force -ErrorAction SilentlyContinue
      Start-Sleep -Milliseconds 500
    }
    throw 'outpost: the running agent could not be stopped'
  }

  # Only SYSTEM (S-1-5-18) and administrators (S-1-5-32-544): the agent's key and records are in here.
  # Any user may make folders in ProgramData, so one that was there before is taken over first.
  function Protect-Folder($dir) {
    if (Test-Path -LiteralPath $dir) {
      if ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "outpost: $dir is a link to another place; remove it first" }
    } else { New-Item -ItemType Directory -Path $dir | Out-Null }
    & icacls.exe $dir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE) { throw "outpost: the permissions of $dir could not be set" }
    $acl = Get-Acl -LiteralPath $dir
    foreach ($rule in @($acl.Access)) {
      $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
      if ($sid -ne 'S-1-5-18' -and $sid -ne 'S-1-5-32-544') { & icacls.exe $dir /remove "*$sid" /Q | Out-Null }
    }
    Get-ChildItem -LiteralPath $dir -Force | ForEach-Object { & icacls.exe $_.FullName /reset /T /C /Q | Out-Null }
  }

  function Write-Text($file, $lines) { [IO.File]::WriteAllLines($file, [string[]]$lines, (New-Object Text.UTF8Encoding $false)) }

  function Set-Setting($name, $value) {
    $lines = @(Get-Content -LiteralPath $EnvFile)
    if ($lines -match "^$name=") { $lines = $lines | ForEach-Object { if ($_ -match "^$name=") { "$name=$value" } else { $_ } } } else { $lines += "$name=$value" }
    Write-Text $EnvFile $lines
  }

  # -ErrorAction here and below: the Task Scheduler commands don't follow $ErrorActionPreference.
  function Register-OutpostTask {
    $action = New-ScheduledTaskAction -Execute $Node -Argument "--env-file=`"$ServiceEnv`" `"$Main`"" -WorkingDirectory $App
    # At every start of Windows; and a check every minute, which does nothing while the agent runs.
    $atStart = New-ScheduledTaskTrigger -AtStartup
    $check = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
      -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -Priority 5
    $who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $atStart, $check -Settings $settings -Principal $who `
      -Description "Outpost agent: does the work asked for at $Gateway. Remove it with the install command and -Uninstall." -Force -ErrorAction Stop | Out-Null
  }

  function Set-MachinePath([bool]$add) {
    $now = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ })
    $want = @($now | Where-Object { $_.TrimEnd('\') -ne $Bin })
    if ($add) { $want += $Bin }
    if (($want -join ';') -ne ($now -join ';')) { [Environment]::SetEnvironmentVariable('Path', ($want -join ';'), 'Machine') }
  }

  # ---------- checks ----------
  $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'outpost: open PowerShell with "Run as administrator", then run the command again' }
  if ([Environment]::OSVersion.Version.Major -lt 10) { throw 'outpost: Windows 10 / Server 2016 or newer is needed' }

  if ($Uninstall) {
    Write-Step 'Removing the Outpost agent'
    Stop-OutpostAgent
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop }
    Set-MachinePath $false
    if (Test-Path -LiteralPath $Base) { Remove-Item -LiteralPath $Base -Recurse -Force }
    if ($Purge) {
      if (Test-Path -LiteralPath $Data) { Remove-Item -LiteralPath $Data -Recurse -Force }
      Write-Note 'Removed its data, logs and settings too.'
    } else { Write-Note "Kept its data, logs and settings ($Data). Add -Purge to delete them." }
    Write-Note "Revoke this server on the admin page too, if it isn't coming back."
    return
  }

  if ($PasskeyUser -and $PasskeyUser -notmatch '^[A-Za-z0-9._-]{2,40}$') { throw 'outpost: -PasskeyUser: not a username' }
  $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  $bundle = $Bundles[$arch]
  if (-not $bundle) { throw "outpost: no agent for this CPU ($arch); x64 and arm64 are supported" }
  if (-not $bundle.File -or -not $bundle.Sha) { throw "outpost: the gateway has no Windows agent for $arch yet (an admin builds them with deploy/build-agent-bundles.sh)" }
  $first = -not (Test-Path -LiteralPath (Join-Path $Data 'identity\identity.json'))
  if ($first -and -not $Code) { throw 'outpost: a new server needs -Code <one-time code> from the admin page (Server card)' }

  Write-Step "Outpost agent $Version from $Gateway"

  # ---------- download and check ----------
  Write-Step "Downloading $($bundle.File)"
  New-Item -ItemType Directory -Force -Path $Base, $Bin | Out-Null
  $zip = Join-Path $Base 'download.zip'
  $new = "$App.new"
  $old = "$App.old"
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri "$Gateway/agent-bundles/$($bundle.File)" -OutFile $zip -UseBasicParsing
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $bundle.Sha) { throw "outpost: the download doesn't match its SHA-256; nothing was changed" }
    Write-Note "SHA-256 checked: $($bundle.Sha)"
    if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Recurse -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $new)
  } finally {
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
  }
  & (Join-Path $new 'node\node.exe') -e 'process.exit(0)'
  if ($LASTEXITCODE) { throw "outpost: the bundled Node.js doesn't run on this system" }

  # ---------- settings (first time), folders ----------
  Protect-Folder $Data
  New-Item -ItemType Directory -Force -Path (Join-Path $Data 'logs') | Out-Null
  if (-not (Test-Path -LiteralPath $EnvFile)) {
    Write-Step "Settings: $EnvFile"
    if (-not $Scope) { $Scope = (@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { "$($_.DeviceID)\" }) -join ',') }
    if (-not $Workspace) { $Workspace = Join-Path $env:SystemDrive '\outpost' }
    Write-Text $EnvFile @(
      '# Outpost agent settings (administrators only). After changing: outpost-agent restart',
      "# No AI key here: the Outpost gateway at $Gateway holds it and calls the AI for this agent.",
      '',
      '# What the agent may reach (comma-separated). Default: every fixed drive, narrowed by permissions.',
      "OUTPOST_SCOPE=$Scope",
      '# The first working folder, offered to the gateway when it has no workspaces yet.',
      "OUTPOST_ALLOWED_ROOT=$Workspace",
      '# Approving a change: off = a click in the browser; required = signed with your passkey too.',
      'OUTPOST_SIGNED_APPROVALS=off',
      "# Where passkey signatures for approvals may come from: the gateway's own address.",
      "OUTPOST_APPROVAL_ORIGINS=$Gateway",
      '# Secrets the agent may read after all (full paths, comma-separated). It never reads them by default.',
      'OUTPOST_SECRETS_ALLOW='
    )
  } elseif ($Scope) { Set-Setting 'OUTPOST_SCOPE' $Scope }
  if ($PasskeyUser) { Set-Setting 'OUTPOST_SIGNED_APPROVALS' 'required' }
  # Paths, written on every install; choices are in agent.env, which stays.
  Write-Text $ServiceEnv @(
    'NODE_ENV=production',
    "OUTPOST_ENV_FILE='$EnvFile'",
    "OUTPOST_AGENT_DB='$(Join-Path $Data 'agent.db')'",
    "OUTPOST_SNAPSHOTS_DIR='$(Join-Path $Data 'snapshots')'",
    "OUTPOST_AGENT_AUDIT_LOG='$(Join-Path $Data 'logs\audit.jsonl')'",
    "OUTPOST_AGENT_IDENTITY_DIR='$(Join-Path $Data 'identity')'",
    "OUTPOST_AGENT_ENROL_FILE='$(Join-Path $Data 'agent-enrol')'",
    "OUTPOST_LOG_FILE='$Log'",
    "OUTPOST_GIT_DIR='$(Join-Path $App 'git\cmd')'"
  )
  $root = (Get-Content -LiteralPath $EnvFile | Where-Object { $_ -like 'OUTPOST_ALLOWED_ROOT=*' } | Select-Object -First 1) -replace '^[^=]*=', ''
  if ($root -and -not (Test-Path -LiteralPath $root)) {
    New-Item -ItemType Directory -Path $root | Out-Null
    # Everyone may read it, as /srv/outpost on Linux; only administrators and the agent change it.
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
  }

  # ---------- swap in the new version ----------
  Write-Step "Installing to $App"
  Stop-OutpostAgent
  if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
  if (Test-Path -LiteralPath $App) { Move-Item -LiteralPath $App -Destination $old }
  Move-Item -LiteralPath $new -Destination $App
  Write-Text (Join-Path $Bin 'outpost-agent.cmd') @(
    '@echo off',
    'rem outpost-agent status ^| logs ^| restart ^| passkey-code (user) ^| passkeys [remove (id)] ^| enrol (code) [--replace]',
    'setlocal',
    'set OUTPOST_CLI=outpost-agent',
    'if "%~1"=="status" goto status',
    'if "%~1"=="logs" goto logs',
    'if "%~1"=="restart" goto restart',
    'if "%~1"=="passkey-code" goto run',
    'if "%~1"=="passkeys" goto run',
    'if "%~1"=="enrol" goto run',
    'echo usage: outpost-agent status ^| logs ^| restart ^| passkey-code (user) ^| passkeys [remove (id)] ^| enrol (code) [--replace]   (as administrator)',
    'exit /b 1',
    ':status',
    "powershell -NoProfile -Command `"Get-ScheduledTask '$TaskName' | Select-Object TaskName, State | Format-List; Get-ScheduledTaskInfo '$TaskName' | Select-Object LastRunTime | Format-List`"",
    'exit /b',
    ':logs',
    "powershell -NoProfile -Command `"Get-Content -LiteralPath '$Log' -Tail 100`"",
    'exit /b',
    ':restart',
    "powershell -NoProfile -Command `"Stop-ScheduledTask '$TaskName'; Start-Sleep 2; Start-ScheduledTask '$TaskName'`"",
    'exit /b',
    ':run',
    "`"$Node`" --env-file=`"$ServiceEnv`" `"$Main`" %*"
  )
  Set-MachinePath $true

  # ---------- enrolment ----------
  $env:OUTPOST_CLI = 'outpost-agent'
  try {
    if ($Code) {
      if (-not $first -and -not $Replace) { Write-Note 'Already enrolled; the code was not used. (To enrol again, e.g. after it was revoked: add -Replace.)' }
      else {
        Write-Step 'Enrolling with the gateway'
        $enrol = @("--env-file=$ServiceEnv", $Main, 'enrol', $Code)
        if ($Replace) { $enrol += '--replace' }
        & $Node $enrol
        if ($LASTEXITCODE) {
          # A server that was already enrolled keeps its identity: leave it running.
          if (-not $first) { Register-OutpostTask; Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop }
          throw 'outpost: enrolment failed (see above). Get a new code on the admin page and run the command again.'
        }
      }
    }

    # ---------- start, or put the previous version back ----------
    Write-Step 'Starting'
    if (Test-Path -LiteralPath $Log) { Move-Item -LiteralPath $Log -Destination "$Log.1" -Force }
    Register-OutpostTask
    Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $connected = $false
    $running = $false
    for ($i = 0; $i -lt 40; $i++) {
      Start-Sleep -Seconds 1
      $running = (Get-ScheduledTask -TaskName $TaskName).State -eq 'Running'
      if ((Test-Path -LiteralPath $Log) -and (Select-String -LiteralPath $Log -Pattern 'Connected to the gateway' -SimpleMatch -Quiet)) { $connected = $true; break }
      if ($i -gt 5 -and -not $running) { break }
    }
    if (-not $running -and -not $connected) {
      if (Test-Path -LiteralPath $Log) { Get-Content -LiteralPath $Log -Tail 30 | Write-Host }
      if (Test-Path -LiteralPath $old) {
        Write-Host 'The new version did not start; putting the previous one back.'
        Stop-OutpostAgent
        Remove-Item -LiteralPath $App -Recurse -Force
        Move-Item -LiteralPath $old -Destination $App
        Register-OutpostTask
        Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
      }
      throw 'outpost: the agent did not start (see the log above)'
    }
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
    if ($connected) { Write-Note 'Running, and connected to the gateway.' } else { Write-Note 'Running, but not connected to the gateway yet: check with: outpost-agent logs' }

    if ($PasskeyUser) {
      Write-Step 'Passkey for approvals (required on this server)'
      & $Node "--env-file=$ServiceEnv" $Main passkey-code $PasskeyUser
      Write-Note "Type it on the Account page (Passkeys for approvals) while signed in as $PasskeyUser."
    }
  } finally { Remove-Item Env:\OUTPOST_CLI -ErrorAction SilentlyContinue }

  Write-Step "Done: Outpost agent $Version"
  Write-Note "Settings: $EnvFile   Logs: $Data\logs"
  Write-Note 'It starts with Windows and is started again if it stops: nothing to maintain.'
  Write-Note 'Helper (a new window, as administrator): outpost-agent status | logs | restart | passkey-code <user> | passkeys'
  Write-Note 'Update: run the same command again. Remove: the same with -Uninstall instead of -Code ...'
}

Install-OutpostAgent

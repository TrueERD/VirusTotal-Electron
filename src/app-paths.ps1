# Called by the main process. The executable path is data, never command text.
$ErrorActionPreference = 'Stop'
$exe = [IO.Path]::GetFullPath($env:VT_DESKTOP_PATH)
if ([IO.Path]::GetFileName($exe) -ne 'VirusTotal-Desktop.exe' -or -not [IO.File]::Exists($exe)) {
    throw 'Missing packaged executable'
}

$base = 'Software\Microsoft\Windows\CurrentVersion\App Paths'
$owner = 'TrueERD.VirusTotalDesktop'
$names = @('vt', 'virustotal', 'vt-desktop')
$userHive = [Microsoft.Win32.Registry]::CurrentUser

function Test-DesktopRegistration($key) {
    return ($null -ne $key -and $key.SubKeyCount -eq 0 -and $key.ValueCount -eq 2 -and
        $key.GetValue('Owner') -eq $owner -and $key.GetValue('') -eq $exe)
}

function Test-NameInUse($name) {
    $relative = "$base\$name.exe"
    foreach ($key in @("HKCU:\$relative", "HKLM:\$relative",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\$name.exe",
        "HKCU:\Software\Classes\$name", "HKLM:\Software\Classes\$name")) {
        if (Test-Path -LiteralPath $key) { return $true }
    }
    if (Get-Command -Name $name, "$name.exe" -All -ErrorAction SilentlyContinue) { return $true }
    $dirs = @($env:USERPROFILE, $env:SystemRoot, [Environment]::SystemDirectory,
        "$env:LOCALAPPDATA\Microsoft\WindowsApps", [IO.Path]::GetDirectoryName($exe),
        [Environment]::CurrentDirectory) + ($env:PATH -split ';')
    foreach ($dir in $dirs) {
        if (-not $dir) { continue }
        foreach ($suffix in @('', '.exe', '.com', '.bat', '.cmd', '.lnk')) {
            $candidate = [IO.Path]::Combine($dir.Trim('"'), $name + $suffix)
            if ([IO.File]::Exists($candidate) -or [IO.Directory]::Exists($candidate)) { return $true }
        }
    }
    return $false
}

# Look for this exact installation before considering another alias.
foreach ($name in $names) {
    $relative = "$base\$name.exe"
    $key = $userHive.OpenSubKey($relative)
    if ($null -eq $key) { continue }
    try { $ours = Test-DesktopRegistration $key } finally { $key.Close() }
    if (-not $ours) { continue }
    if ($env:VT_DESKTOP_ACTION -eq 'disable' -and $env:VT_DESKTOP_NAME -eq $name) {
        $userHive.DeleteSubKey($relative)
        "disabled $name"
    } else {
        "enabled $name"
    }
    return
}

if ($env:VT_DESKTOP_ACTION -eq 'disable') { throw 'Registration changed' }
foreach ($name in $names) {
    if (Test-NameInUse $name) { continue }
    if ($env:VT_DESKTOP_ACTION -eq 'inspect') {
        "available $name"
        return
    }
    if ($env:VT_DESKTOP_ACTION -ne 'enable' -or $env:VT_DESKTOP_NAME -ne $name) {
        throw 'Name no longer available'
    }
    $relative = "$base\$name.exe"
    $key = $userHive.CreateSubKey($relative)
    try {
        if ($key.ValueCount -or $key.SubKeyCount) { throw 'Name already in use' }
        $key.SetValue('Owner', $owner)
        $key.SetValue('', $exe, [Microsoft.Win32.RegistryValueKind]::String)
        if (-not (Test-DesktopRegistration $key)) { throw 'Registration failed' }
    } finally { $key.Close() }
    "enabled $name"
    return
}
'unavailable'

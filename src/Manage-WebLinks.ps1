[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('Status', 'Register', 'Configure', 'Remove')][string]$Action = 'Status')

$ErrorActionPreference = 'Stop'
$appName = 'Claude Desktop Protection Web Links'
$progId = 'ClaudeDesktopProtection.WebLinks'
$appRoot = 'Software\ClaudeDesktopProtection\WebLinks'
$capabilities = "$appRoot\Capabilities"
$registered = 'Software\RegisteredApplications'
$classRoot = "Software\Classes\$progId"
$binary = Join-Path $PSScriptRoot 'ClaudeWebLinks.exe'
$openCommand = '"{0}" "%1"' -f $binary
$settingsUri = 'ms-settings:defaultapps?registeredAppUser=' + [uri]::EscapeDataString($appName)
$root = [Microsoft.Win32.Registry]::CurrentUser
$receipt = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeDesktopProtection\WebLinks.registered'

function Read-Value([string]$Path, [string]$Name) {
    $key = $root.OpenSubKey($Path)
    if ($key) {
        try { $key.GetValue($Name) }
        finally { $key.Dispose() }
    }
}

function Write-Value([string]$Path, [string]$Name, [string]$Value) {
    $key = $root.CreateSubKey($Path)
    try { $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String) }
    finally { $key.Dispose() }
}

function Read-ProtocolChoice([string]$Protocol) {
    $path = "Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$Protocol"
    $latest = Read-Value "$path\UserChoiceLatest\ProgId" 'ProgId'
    if (!$latest) { $latest = Read-Value "$path\UserChoiceLatest" 'ProgId' }
    if ($latest) { return $latest }
    return Read-Value "$path\UserChoice" 'ProgId'
}

function Get-RegistrationStatus {
    [pscustomobject]@{
        Http = Read-ProtocolChoice 'http'
        Https = Read-ProtocolChoice 'https'
        Listed = (Read-Value $registered $appName) -eq $capabilities
        ExpectedCommand = (Read-Value "$classRoot\shell\open\command" '') -eq $openCommand
        Settings = $settingsUri
    }
}

if ($Action -eq 'Status') {
    Get-RegistrationStatus
    return
}

if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this per-user command from a non-elevated PowerShell window.'
}
$previousRegistration = Read-Value $registered $appName
$previousCommand = Read-Value "$classRoot\shell\open\command" ''
if (($previousRegistration -and $previousRegistration -ne $capabilities) -or
    ($previousCommand -and $previousCommand -ne $openCommand)) {
    throw 'Another registration already uses the dispatcher identifiers.'
}

$ours = (Test-Path -LiteralPath $receipt -PathType Leaf) -and ((Get-Content -LiteralPath $receipt -Raw).Trim() -ceq $progId)
if (!$ours -and ((Test-Path -LiteralPath "HKCU:\$classRoot") -or (Test-Path -LiteralPath "HKCU:\$appRoot") -or $previousRegistration)) {
    throw 'Cannot confirm ownership of the existing registration.'
}
if ($Action -eq 'Remove' -and !$ours) { Get-RegistrationStatus; return }

if ($Action -in 'Register', 'Configure') {
    $dir=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ClaudeDesktopProtection'
    if ($PSScriptRoot -ine $dir -or !(Test-Path -LiteralPath $binary -PathType Leaf) -or
        !(Test-Path -LiteralPath (Join-Path $dir 'Browser\firefox.exe') -PathType Leaf)) {
        throw 'Install the companion and its dedicated Firefox first.'
    }
    if ($PSCmdlet.ShouldProcess("HKCU: $appName", 'Register HTTP and HTTPS as selectable handlers')) {
        [void](New-Item -ItemType Directory -Path (Split-Path -Parent $receipt) -Force)
        Set-Content -LiteralPath $receipt -Value $progId -Encoding ASCII
        Write-Value $classRoot '' $appName
        Write-Value $classRoot 'URL Protocol' ''
        Write-Value "$classRoot\DefaultIcon" '' ('"{0}",0' -f $binary)
        Write-Value "$classRoot\shell\open\command" '' $openCommand
        Write-Value $capabilities 'ApplicationName' $appName
        Write-Value $capabilities 'ApplicationDescription' 'Opens Claude links through the existing protected Firefox and other sites in Edge.'
        Write-Value "$capabilities\URLAssociations" 'http' $progId
        Write-Value "$capabilities\URLAssociations" 'https' $progId
        Write-Value $registered $appName $capabilities
    }
}
else {
    $state = Get-RegistrationStatus
    if ($state.Http -eq $progId -or $state.Https -eq $progId) {
        throw 'In Windows Default Apps, select another browser for HTTP and HTTPS before removing the handler.'
    }
    if ($PSCmdlet.ShouldProcess("HKCU: $appName", 'Remove the dispatcher registration')) {
        $apps = $root.OpenSubKey($registered, $true)
        if ($apps) {
            try { $apps.DeleteValue($appName, $false) }
            finally { $apps.Dispose() }
        }
        $root.DeleteSubKeyTree($classRoot, $false)
        $root.DeleteSubKeyTree($appRoot, $false)
        if (Test-Path -LiteralPath $receipt -PathType Leaf) { Remove-Item -LiteralPath $receipt -Force }
    }
}
Get-RegistrationStatus

if ($Action -eq 'Configure' -and !$WhatIfPreference) {
    Start-Process $settingsUri
}
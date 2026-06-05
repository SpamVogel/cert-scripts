<#
.SYNOPSIS
KB5062710 Windows Secure Boot Certificates 2023

.DESCRIPTION
Updates to the new Windows Secure Boot Certificates 2023.
Prerequisites: BIOS and OS are up-to-date.

.NOTES
https://learn.microsoft.com/en-us/powershell/module/secureboot/?view=windowsserver2016-ps

.LINK
https://support.microsoft.com/en-us/topic/windows-secure-boot-certificate-expiration-and-ca-updates-7ff40d33-95dc-4c3c-8725-a9b95457578e
https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance?view=windows-10#14-signature-databases-db-and-dbx
https://support.microsoft.com/en-us/topic/registry-key-updates-for-secure-boot-windows-devices-with-it-managed-updates-a7be69c9-4634-42e1-9ca1-df06f43f360d
https://techcommunity.microsoft.com/blog/windows-itpro-blog/updating-microsoft-secure-boot-keys/4055324
#>

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Restarting with Administrator privileges..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

# At this point the script runs with admin privileges
Write-Host "Running as Administrator"

Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\" -Name "AvailableUpdates" -Value 0x5944
Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"
Write-Host "Bootup the system two times"
Read-Host "Press Enter to shut down and restart the system"
& shutdown.exe /r /t 0

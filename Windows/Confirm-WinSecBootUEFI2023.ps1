<#
.SYNOPSIS
KB5062710 Windows Secure Boot Certificates 2023

.DESCRIPTION
Checks wether the system has been updated to use the new Windows Secure Boot Certificates 2023.
Optional: Use after Update-WinSecBootUEFI2023.ps1 for verification. 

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

Write-Host "SecureBoot is active: $(Confirm-SecureBootUEFI)"

Write-Host "Verifying active system: "
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI KEK).bytes) -match 'Microsoft Corporation KEK 2K CA 2023')
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) -match 'Windows UEFI CA 2023')
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) -match 'Microsoft UEFI CA 2023')
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) -match 'Microsoft Option ROM UEFI CA 2023')

Write-Host "Verifying bios default variables: "
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI KEKdefault).bytes) -match 'Microsoft Corporation KEK 2K CA 2023')
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI dbdefault).bytes) -match 'Windows UEFI CA 2023')
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI dbdefault).bytes) -match 'Microsoft UEFI CA 2023')
([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI dbdefault).bytes) -match 'Microsoft Option ROM UEFI CA 2023')

Write-Host "Verifying Certificate with which the Boot-Manager is signed: "
mountvol S: /s
Write-Host "Expected Boot-Manager Issuer: CN=Windows UEFI CA 2023, O=Microsoft Corporation, C=US"
Get-PfxCertificate -FilePath "S:\EFI\Microsoft\Boot\bootmgfw.efi" | Format-List Issuer, Subject, NotBefore, NotAfter
Write-Host "Information: Certificate chain remains 2010/2011 for backwards compatability"
$sig = Get-AuthenticodeSignature "S:\EFI\Microsoft\Boot\bootmgfw.efi"
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
$chain.Build($sig.SignerCertificate)
$chain.ChainElements |
ForEach-Object {
    $_.Certificate | Format-List Subject,Issuer,NotBefore,NotAfter
}
mountvol S: /d

Write-Host "Verifying registry values: "
#reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\" /S
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\" -Name AvailableUpdates).AvailableUpdates
<# AvailableUpdates
0x0040 (Windows UEFI CA 2023)
0x0800 (Microsoft UEFI CA 2023)
0x1000 (Microsoft Option ROM UEFI CA 2023)
0x0004 (Microsoft Corporation KEK 2K CA 2023)
0x0100 (Activate Windows UEFI CA 2023 signed Boot-Manager)
#>

#SecureBoot is activated and up-to-date
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\SBAT\" -Name UpdateStatus).UpdateStatus -eq 3
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\" -Name WindowsUEFICA2023Capable).WindowsUEFICA2023Capable -eq 2
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\" -Name UEFICA2023Status).UEFICA2023Status -eq "Updated"
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State\" -Name UEFISecureBootEnabled).UEFISecureBootEnabled -eq 1

Get-WinEvent -ProviderName Microsoft-Windows-TPM-WMI -MaxEvents 10 | Format-List TimeCreated, LevelDisplayName, Id, Message

# Creates a Hyper-V generation 1 VM from vm/out/bgprouter.vhdx and starts it.
# Run from any PowerShell; it asks for elevation itself (Hyper-V needs it).
#   .\vm\make-vm.ps1 [-Name bgprouter] [-Switch "Default Switch"] [-Pair [-Capture]] [-ExtraNics 2] [-NoStart] [-Replace]
#
# -Pair creates two VMs, <Name>-1 and <Name>-2, joined by the private switch <Name>-link.
# Each has eth0 (GigabitEthernet0/0/0) on -Switch and eth1 (GigabitEthernet0/0/1) on the
# link. Both start from the same image, so give them different router ids and address the
# link from the router CLI; the script prints the commands.
#
# -Capture (with -Pair) lets Wireshark on this host see the link: the switch is made
# Internal, eth1 of <Name>-1 is mirrored to the host adapter "vEthernet (<Name>-link)",
# and everything but the capture driver is unbound from that adapter so Windows stays quiet
# on the link. Running -Pair again without -Capture makes the switch Private again.
param(
  [string]$Name = "bgprouter",
  [string]$Switch = "Default Switch",
  [string]$Disk = (Join-Path $PSScriptRoot "out\bgprouter.vhdx"),
  [int]$Cpus = 2,
  [int64]$Memory = 1GB,
  [switch]$Pair,            # two VMs with a private link between them
  [switch]$Capture,         # with -Pair: mirror the link to this host for Wireshark
  [int]$ExtraNics = 0,      # additional adapters per VM, each on its own private switch
  [switch]$NoStart,
  [switch]$Replace          # delete existing VMs of the same names first
)
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
  $a = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-File", "`"$PSCommandPath`"", "-Name", $Name, "-Switch", "`"$Switch`"", "-Disk", "`"$Disk`"", "-Cpus", $Cpus, "-Memory", $Memory, "-ExtraNics", $ExtraNics)
  if ($Pair) { $a += "-Pair" }
  if ($Capture) { $a += "-Capture" }
  if ($NoStart) { $a += "-NoStart" }
  if ($Replace) { $a += "-Replace" }
  Start-Process powershell -Verb RunAs -ArgumentList $a
  return
}

if ($Capture -and -not $Pair) { throw "-Capture needs -Pair" }
if (-not (Test-Path $Disk)) { throw "Disk image not found: $Disk (run: bash vm/build.sh)" }
if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) { throw "Hyper-V PowerShell module is not installed" }
if (-not (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue)) {
  throw "Virtual switch '$Switch' not found. Available: $((Get-VMSwitch).Name -join ', ')"
}
$names = @($Name)
$link = $null
if ($Pair) {
  $names = @("$Name-1", "$Name-2")
  $link = "$Name-link"
  $sw = Get-VMSwitch -Name $link -ErrorAction SilentlyContinue
  # Internal is what an earlier -Capture run leaves behind
  if ($sw -and $sw.SwitchType -eq "External") { throw "Virtual switch '$link' exists but is External, not Private or Internal" }
}
# check every name before removing anything
if (-not $Replace) {
  foreach ($n in $names) {
    if (Get-VM -Name $n -ErrorAction SilentlyContinue) { throw "VM '$n' already exists (use -Replace to recreate it)" }
  }
}

# the link switch: Internal gives the host an adapter to capture on, Private does not
if ($link) {
  $type = if ($Capture) { "Internal" } else { "Private" }
  if (-not $sw) { New-VMSwitch -Name $link -SwitchType $type | Out-Null }
  elseif ($sw.SwitchType -ne $type) { Set-VMSwitch -Name $link -SwitchType $type }
}

function Add-PrivateNic([string]$VMName, [string]$SwitchName, [string]$Nic) {
  if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) { New-VMSwitch -Name $SwitchName -SwitchType Private | Out-Null }
  Add-VMNetworkAdapter -VMName $VMName -SwitchName $SwitchName -Name $Nic
  Set-VMNetworkAdapter -VMName $VMName -Name $Nic -MacAddressSpoofing On
}

function New-RouterVM([string]$VMName) {
  $old = Get-VM -Name $VMName -ErrorAction SilentlyContinue
  if ($old) {
    Stop-VM $old -TurnOff -Force -ErrorAction SilentlyContinue
    Remove-VM $old -Force
  }

  $dir = Join-Path (Get-VMHost).VirtualMachinePath $VMName
  New-Item -ItemType Directory -Force $dir | Out-Null
  $vhd = Join-Path $dir "$VMName.vhdx"
  Copy-Item $Disk $vhd -Force

  $vm = New-VM -Name $VMName -Generation 1 -MemoryStartupBytes $Memory -VHDPath $vhd -SwitchName $Switch
  Set-VMProcessor $vm -Count $Cpus
  Set-VMMemory $vm -DynamicMemoryEnabled $false
  Set-VM $vm -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
  # a router forwards frames for other MACs
  Set-VMNetworkAdapter -VMName $VMName -MacAddressSpoofing On

  # adapters appear in the guest in the order they are added: the link is eth1
  $eth = 1
  if ($link) { Add-PrivateNic $VMName $link "eth$eth"; $eth++ }
  for ($i = 1; $i -le $ExtraNics; $i++) {
    Add-PrivateNic $VMName "$VMName-link$i" "eth$eth"
    $eth++
  }

  if (-not $NoStart) { Start-VM $vm }
  "Created VM '$VMName' ($Cpus vCPU, $($Memory / 1MB) MiB, switch '$Switch', $($eth - 1) private adapters)."
}

foreach ($n in $names) { New-RouterVM $n }

if ($Capture) {
  $hostNic = "vEthernet ($link)"
  # one mirrored end carries both directions; mirroring both would duplicate every frame
  Set-VMNetworkAdapter -VMName $names[0] -Name "eth1" -PortMirroring Source
  Set-VMNetworkAdapter -ManagementOS -Name $link -PortMirroring Destination
  # the host adapter can take a moment to appear after the switch changes type
  for ($i = 0; $i -lt 20 -and -not (Get-NetAdapter -Name $hostNic -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
  # without this Windows sends DHCP and discovery traffic onto the link
  Get-NetAdapterBinding -Name $hostNic |
    Where-Object { $_.Enabled -and $_.ComponentID -notlike "*npcap*" } |
    ForEach-Object { Disable-NetAdapterBinding -Name $hostNic -ComponentID $_.ComponentID }
}

"Login: root / bgprouter (router CLI), linux / bgprouter (Linux shell)"
foreach ($n in $names) { "Console: vmconnect localhost $n" }
if ($Pair) {
  ""
  "The VMs are linked on eth1 (GigabitEthernet0/0/1) by $($type.ToLower()) switch '$link'. To address the link:"
  for ($i = 1; $i -le 2; $i++) {
    ""
    "  on $($names[$i - 1]):"
    "    configure terminal"
    "     hostname router$i"
    "     router-id 10.255.255.$i"
    "     interface GigabitEthernet0/0/1"
    "      ip address 10.0.12.$i/30"
    "    end"
    "    write memory"
  }
  ""
  if ($Capture) { "To capture the link, open '$hostNic' in Wireshark (needs Npcap)." }
  else { "To capture the link, run 'tcpdump -ni eth1' from the 'linux' login of either VM." }
}

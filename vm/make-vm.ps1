# Creates a Hyper-V generation 1 VM from vm/out/bgprouter.vhdx and starts it.
# Run from any PowerShell; it asks for elevation itself (Hyper-V needs it).
#   .\vm\make-vm.ps1 [-Name bgprouter] [-Switch "Default Switch"] [-ExtraNics 2] [-NoStart] [-Replace]
param(
  [string]$Name = "bgprouter",
  [string]$Switch = "Default Switch",
  [string]$Disk = (Join-Path $PSScriptRoot "out\bgprouter.vhdx"),
  [int]$Cpus = 2,
  [int64]$Memory = 1GB,
  [int]$ExtraNics = 0,      # additional adapters on private switches for routed links
  [switch]$NoStart,
  [switch]$Replace          # delete an existing VM of the same name first
)
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
  $a = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-File", "`"$PSCommandPath`"", "-Name", $Name, "-Switch", "`"$Switch`"", "-Disk", "`"$Disk`"", "-Cpus", $Cpus, "-Memory", $Memory, "-ExtraNics", $ExtraNics)
  if ($NoStart) { $a += "-NoStart" }
  if ($Replace) { $a += "-Replace" }
  Start-Process powershell -Verb RunAs -ArgumentList $a
  return
}

if (-not (Test-Path $Disk)) { throw "Disk image not found: $Disk (run: bash vm/build.sh)" }
if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) { throw "Hyper-V PowerShell module is not installed" }
if (-not (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue)) {
  throw "Virtual switch '$Switch' not found. Available: $((Get-VMSwitch).Name -join ', ')"
}
$old = Get-VM -Name $Name -ErrorAction SilentlyContinue
if ($old) {
  if (-not $Replace) { throw "VM '$Name' already exists (use -Replace to recreate it)" }
  Stop-VM $old -TurnOff -Force -ErrorAction SilentlyContinue
  Remove-VM $old -Force
}

$dir = Join-Path (Get-VMHost).VirtualMachinePath $Name
New-Item -ItemType Directory -Force $dir | Out-Null
$vhd = Join-Path $dir "$Name.vhdx"
Copy-Item $Disk $vhd -Force

$vm = New-VM -Name $Name -Generation 1 -MemoryStartupBytes $Memory -VHDPath $vhd -SwitchName $Switch
Set-VMProcessor $vm -Count $Cpus
Set-VMMemory $vm -DynamicMemoryEnabled $false
Set-VM $vm -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
# a router forwards frames for other MACs
Set-VMNetworkAdapter -VMName $Name -MacAddressSpoofing On

for ($i = 1; $i -le $ExtraNics; $i++) {
  $sw = "$Name-link$i"
  if (-not (Get-VMSwitch -Name $sw -ErrorAction SilentlyContinue)) { New-VMSwitch -Name $sw -SwitchType Private | Out-Null }
  Add-VMNetworkAdapter -VMName $Name -SwitchName $sw -Name "eth$i"
  Set-VMNetworkAdapter -VMName $Name -Name "eth$i" -MacAddressSpoofing On
}

if (-not $NoStart) { Start-VM $vm }
"Created VM '$Name' ($Cpus vCPU, $($Memory / 1MB) MiB, switch '$Switch', $ExtraNics extra adapters)."
"Console: vmconnect localhost $Name    Login: root / bgprouter (router CLI), linux / bgprouter (Linux shell)"

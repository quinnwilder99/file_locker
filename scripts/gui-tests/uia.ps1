# UI Automation helpers for driving File Locker's windows.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
$A = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]

# The File Locker under test. Windows are only looked up in this process, so
# the tests never touch a File Locker the user is running.
$script:AppPid = 0
function Use-Process([int]$id) { $script:AppPid = $id }

function Get-AppCondition($property, $value) {
  if (-not $script:AppPid) { throw "call Use-Process first" }
  New-Object System.Windows.Automation.AndCondition(
    (New-Object System.Windows.Automation.PropertyCondition($property, $value)),
    (New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $script:AppPid)))
}

# The hidden window's class; must match settings::instance_suffix.
function Get-ShellClass([string]$dataDir) {
  $id = $dataDir.ToLowerInvariant() -replace '[^a-z0-9]', '_'
  if ($id.Length -gt 150) { $id = $id.Substring($id.Length - 150) }
  "FileLocker.Shell.$id"
}

# Presses a key in one window, whatever has the keyboard focus on the desktop.
if (-not ("Keys2" -as [type])) {
Add-Type 'using System; using System.Runtime.InteropServices; public static class Keys2 { [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l); }'
}
function Send-Key($win, [ValidateSet("Enter", "Escape")][string]$key) {
  $vk, $scan = if ($key -eq "Enter") { 0x0D, 0x1C } else { 0x1B, 0x01 }
  $h = [IntPtr]$win.Current.NativeWindowHandle
  [Keys2]::PostMessageW($h, 0x100, [IntPtr]$vk, [IntPtr](1 -bor ($scan -shl 16))) | Out-Null
  [Keys2]::PostMessageW($h, 0x101, [IntPtr]$vk, [IntPtr](0xC0000001L -bor ($scan -shl 16))) | Out-Null
}

function Get-Win([string]$title, [int]$timeoutMs = 10000) {
  $deadline = (Get-Date).AddMilliseconds($timeoutMs)
  do {
    $cond = Get-AppCondition $A::NameProperty $title
    $w = $A::RootElement.FindFirst($TS::Children, $cond)
    if ($w) { return $w }
    Start-Sleep -Milliseconds 200
  } while ((Get-Date) -lt $deadline)
  throw "window '$title' not found"
}

function Dump($el, [int]$depth = 0) {
  $kids = $el.FindAll($TS::Children, [System.Windows.Automation.Condition]::TrueCondition)
  foreach ($k in $kids) {
    $c = $k.Current
    "{0}{1} '{2}' enabled={3}" -f ("  " * $depth), $c.ControlType.ProgrammaticName, $c.Name, $c.IsEnabled
    if ($depth -lt 12) { Dump $k ($depth + 1) }
  }
}

function Find-Named($root, [string]$name) {
  $cond = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, $name)
  $el = $null
  for ($i = 0; $i -lt 30 -and -not $el; $i++) {
    $el = $root.FindFirst($TS::Descendants, $cond)
    if (-not $el) { Start-Sleep -Milliseconds 100 }
  }
  if (-not $el) { throw "element '$name' not found" }
  $el
}

function Click($root, [string]$name) {
  $el = Find-Named $root $name
  for ($i = 0; $i -lt 30 -and -not $el.Current.IsEnabled; $i++) { Start-Sleep -Milliseconds 100; $el = Find-Named $root $name }
  $p = $null
  if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke(); return }
  if ($el.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { $p.Toggle(); return }
  throw "element '$name' cannot be clicked"
}

# Edit controls in document order.
function Get-Edits($root) {
  $cond = New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit)
  @($root.FindAll($TS::Descendants, $cond))
}

function Set-Text($el, [string]$text) {
  $p = $null
  if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$p)) { $p.SetValue($text); return }
  $el.SetFocus(); Start-Sleep -Milliseconds 100
  [System.Windows.Forms.SendKeys]::SendWait("^a"); [System.Windows.Forms.SendKeys]::SendWait($text)
}

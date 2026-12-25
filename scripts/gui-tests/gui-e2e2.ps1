# Second GUI test: auto-lock triggers, drive removal, Move into vault, tray menu.
# Run after gui-e2e.ps1 (reuses its vault "Test Vault").
param([string]$Exe = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "target\debug\FileLocker.exe"))
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$S = Join-Path $env:TEMP "FileLockerGuiTest"
New-Item -ItemType Directory -Force $S | Out-Null
. "$Here\uia.ps1"
$shot = "$Here\shot.ps1"
$data = "$S\appdata"; $vaults = "$S\vaults"; $vault = "$vaults\Test Vault"
$env:FILE_LOCKER_DATA_DIR = $data
$PW = "CorrectHorse42"
if (-not ("Native" -as [type])) {
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class Native {
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, IntPtr title);
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
}
"@
}
function Step($t) { Write-Host "== $t" }
function Wait-Until([scriptblock]$cond, [string]$what, [int]$ms = 20000) {
  $deadline = (Get-Date).AddMilliseconds($ms)
  while (-not (& $cond)) { if ((Get-Date) -gt $deadline) { throw "timed out waiting for: $what" }; Start-Sleep -Milliseconds 200 }
}
function Texts($root) {
  $cond = New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
  @($root.FindAll($TS::Descendants, $cond) | ForEach-Object { $_.Current.Name })
}
function Send-ShellMessage([uint32]$msg, [int64]$w, [int64]$l = 0) {
  $h = [Native]::FindWindowW((Get-ShellClass $data), [IntPtr]::Zero)
  if ($h -eq [IntPtr]::Zero) { throw "shell window not found" }
  [Native]::PostMessageW($h, $msg, [IntPtr]$w, [IntPtr]$l) | Out-Null
}
function Unlock-Test-Vault($main) {
  if ((Texts $main) -match '^Unlocked as drive') { return }
  Click $main "Unlock"
  $u = Get-Win "Unlock vault"
  Set-Text (Get-Edits $u)[0] $PW
  Click $u "Unlock"
  Wait-Until { (Texts $main) -match '^Unlocked as drive' } "unlocked"
}
function Drive($main) { (((Texts $main) -match '^Unlocked as drive ([A-Z]:)$')[0]) -replace 'Unlocked as drive ', '' }

$proc = Get-Process FileLocker -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe } | Select-Object -First 1
if (-not $proc) { $proc = Start-Process $Exe -PassThru }
Use-Process $proc.Id
$main = Get-Win "File Locker"

Step "auto-lock when Windows is locked"
Unlock-Test-Vault $main
Send-ShellMessage 0x02B1 7          # WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK
Wait-Until { (Texts $main) -contains "Locked" } "locked on session lock"

Step "auto-lock when the PC sleeps"
Unlock-Test-Vault $main
Send-ShellMessage 0x0218 4          # WM_POWERBROADCAST, PBT_APMSUSPEND
Wait-Until { (Texts $main) -contains "Locked" } "locked on suspend"

Step "lock-all hotkey"
Unlock-Test-Vault $main
Send-ShellMessage 0x0312 1          # WM_HOTKEY, id 1
Wait-Until { (Texts $main) -contains "Locked" } "locked on hotkey"

Step "lock when the vault's drive disappears"
Unlock-Test-Vault $main
$drive = Drive $main
Rename-Item $vault "$vaults\Moved Away"
Wait-Until { (Texts $main) -contains "Locked" } "locked after the folder vanished" 15000
Wait-Until { -not (Test-Path "$drive\") } "drive gone"
Rename-Item "$vaults\Moved Away" $vault

Step "move into vault (vault locked: unlock on the way)"
$src = "$S\to-move"; Remove-Item -Recurse -Force $src -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$src\Holiday Photos" | Out-Null
1..5 | ForEach-Object { [IO.File]::WriteAllBytes("$src\Holiday Photos\img$_.jpg", (New-Object byte[] (200KB + $_))) }
Set-Content "$src\notes.txt" "move me" -Encoding ascii
Start-Process $Exe -ArgumentList "--move-into", "`"$src\Holiday Photos`"" -Wait
Start-Process $Exe -ArgumentList "--move-into", "`"$src\notes.txt`"" -Wait
$move = Get-Win "Move into vault"
Wait-Until { (Texts $move) -contains "Move 2 items into a vault" } "both items collected"
& $shot -ProcessId $script:AppPid -Title "Move into vault" -Out (Join-Path $S "10-move.png") | Out-Null
Click $move "Move"
$u = Get-Win "Unlock vault"
Set-Text (Get-Edits $u)[0] $PW
Click $u "Unlock"
Wait-Until { (Texts $move) -match '^Moved 2 items into' } "move finished" 60000
& $shot -ProcessId $script:AppPid -Title "Move into vault" -Out (Join-Path $S "11-move-done.png") | Out-Null
$drive = Drive $main
if ((Test-Path "$src\Holiday Photos") -or (Test-Path "$src\notes.txt")) { throw "originals still present" }
if (@(Get-ChildItem "$drive\Holiday Photos").Count -ne 5) { throw "photos missing in vault" }
if ((Get-Content "$drive\notes.txt") -ne "move me") { throw "notes wrong in vault" }
Click $move "Close"

Step "tray menu: Lock all vaults"
# Classic Win32 menu items are not exposed to UI Automation, and a menu opened
# by a synthetic message gets no keyboard focus. Find the item through the
# menu handle and choose from it by message. The real mouse is left alone: if
# someone moves it, a click would land elsewhere.
if (-not ("TrayMenu" -as [type])) {
Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
public static class TrayMenu {
  [DllImport("user32.dll")] static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr m);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetMenuStringW(IntPtr m, uint id, StringBuilder s, int n, uint flags);
  [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
  public static bool Click(IntPtr menuWindow, string text) {
    IntPtr menu = SendMessageW(menuWindow, 0x01E1, IntPtr.Zero, IntPtr.Zero); // MN_GETHMENU
    int n = GetMenuItemCount(menu);
    for (uint i = 0; i < n; i++) {
      var sb = new StringBuilder(256);
      GetMenuStringW(menu, i, sb, 256, 0x400); // MF_BYPOSITION
      if (sb.ToString() != text) continue;
      PostMessageW(menuWindow, 0x01E5, (IntPtr)i, IntPtr.Zero); // MN_SELECTITEM
      return PostMessageW(menuWindow, 0x100, (IntPtr)13, IntPtr.Zero); // Enter
    }
    return false;
  }
}
"@
}
function Click-Tray([string]$item) {
  Send-ShellMessage (0x8000 + 1) 0 0x007B   # WM_TRAY with WM_CONTEXTMENU
  $script:menu = $null
  Wait-Until { $script:menu = $A::RootElement.FindFirst($TS::Children, (Get-AppCondition $A::ClassNameProperty "#32768")); $null -ne $script:menu } "tray menu"
  Start-Sleep -Milliseconds 300
  if (-not [TrayMenu]::Click([IntPtr]$script:menu.Current.NativeWindowHandle, $item)) { throw "menu item '$item' not found" }
}
Click-Tray "Lock all vaults"
Wait-Until { (Texts $main) -contains "Locked" } "locked from tray"

Step "Exit is refused while a recovery key is unsaved"
Click $main "Create vault…"
$create = Get-Win "Create a vault"
$e = Get-Edits $create
Set-Text $e[0] "Second Vault"
Set-Text $e[1] $vaults
Set-Text $e[2] $PW
Set-Text $e[3] $PW
Send-Key $create "Enter"
Wait-Until { (Texts $create) -contains "Save your recovery key" } "recovery key page"
Click-Tray "Exit"
$boxName = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "Finish creating your vault")
$box = $null
Wait-Until { $script:box = $create.FindFirst($TS::Children, $boxName); $null -ne $script:box } "exit warning"
[Native]::PostMessageW([IntPtr]$script:box.Current.NativeWindowHandle, 0x111, [IntPtr]2, [IntPtr]::Zero) | Out-Null  # an OK-only box answers to IDCANCEL
Start-Sleep -Milliseconds 500
if ($proc.HasExited) { throw "File Locker exited and the recovery key is lost" }
Click $create "I saved my recovery key somewhere safe"
Click $create "Finish"
Wait-Until { (Texts $main) -match '^Unlocked as drive' } "second vault unlocked"

Step "vault menu"
Set-Content "$(Drive $main)\important.txt" "back me up" -Encoding ascii
Start-Sleep -Milliseconds 500
$more = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "•••")
# The second vault: the one that is unlocked.
function Open-Menu { $main.FindAll($TS::Descendants, $more)[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); Find-Named $main "Show vault folder" | Out-Null }
Open-Menu
Find-Named $main "Show vault folder" | Out-Null
& $shot -ProcessId $script:AppPid -Title "File Locker" -Out (Join-Path $S "12-menu.png") | Out-Null

Step "check a vault that is unlocked: it is locked first"
Click $main "Check vault…"
$askName = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "Lock the vault first")
Wait-Until { $script:box = $main.FindFirst($TS::Children, $askName); $null -ne $script:box } "question to lock"
[Native]::PostMessageW([IntPtr]$script:box.Current.NativeWindowHandle, 0x111, [IntPtr]6, [IntPtr]::Zero) | Out-Null  # IDYES
$care = Get-Win "Check vault"
Set-Text (Get-Edits $care)[0] $PW
Send-Key $care "Enter"
Wait-Until { (Texts $care) -match 'Checked 1 file:' } "check finished" 60000
& $shot -ProcessId $script:AppPid -Title "Check vault" -Out (Join-Path $S "13-check.png") | Out-Null
Send-Key $care "Escape"

Step "back up"
$dest = "$S\backups\Second Vault backup"
Remove-Item -Recurse -Force "$S\backups" -ErrorAction SilentlyContinue
Open-Menu
Click $main "Back up vault…"
$care = Get-Win "Back up vault"
& $shot -ProcessId $script:AppPid -Title "Back up vault" -Out (Join-Path $S "14-backup.png") | Out-Null
$e = Get-Edits $care
Set-Text $e[0] $dest
Set-Text $e[1] $PW
Click $care "Back up"
Wait-Until { (Texts $care) -match '1 file copied' } "backup finished" 60000
& $shot -ProcessId $script:AppPid -Title "Back up vault" -Out (Join-Path $S "15-backup-done.png") | Out-Null
if (-not (Test-Path "$dest\vault.json")) { throw "no backup at $dest" }
Click $care "Close"
Wait-Until { (Texts $main) -contains "Backed up in the last 24 hours" } "backup age shown"
& $shot -ProcessId $script:AppPid -Title "File Locker" -Out (Join-Path $S "16-main-backup.png") | Out-Null

Step "restore an earlier version"
$unlock = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "Unlock")
$main.FindAll($TS::Descendants, $unlock)[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
$u = Get-Win "Unlock vault"
Set-Text (Get-Edits $u)[0] $PW
Click $u "Unlock"
Wait-Until { (Texts $main) -match '^Unlocked as drive' } "unlocked to change a file"
Set-Content "$(Drive $main)\important.txt" "overwritten by mistake" -Encoding ascii
Start-Sleep -Milliseconds 500
Open-Menu
Click $main "Back up vault…"
Wait-Until { $script:box = $main.FindFirst($TS::Children, $askName); $null -ne $script:box } "question to lock"
[Native]::PostMessageW([IntPtr]$script:box.Current.NativeWindowHandle, 0x111, [IntPtr]6, [IntPtr]::Zero) | Out-Null  # IDYES
$care = Get-Win "Back up vault"
Set-Text (Get-Edits $care)[1] $PW
Click $care "Back up"
Wait-Until { (Texts $care) -match 'kept as an earlier version' } "earlier version kept" 60000
Click $care "Close"
$more2 = $main.FindAll($TS::Descendants, $more)
$more2[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Click $main "Restore from backup…"
$restore = Get-Win "Restore from backup"
Wait-Until { (Texts $restore) -match '^Replaced or deleted on ' } "earlier version listed"
$e = Get-Edits $restore
if ($e[0].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value -ne $dest) { throw "backup folder not filled in" }
Set-Text $e[1] "wrong password"
$open = New-Object System.Windows.Automation.AndCondition(
  (New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "Open")),
  (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
$restore.FindAll($TS::Descendants, $open)[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Wait-Until { (Texts $restore) -match 'does not open this backup' } "wrong password refused"
Set-Text $e[1] $PW
$restore.FindAll($TS::Descendants, $open)[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Wait-Until { (Texts $restore) -match '^Open, read-only, as drive [A-Z]:$' } "version opened" 30000
$vdrive = (((Texts $restore) -match '^Open, read-only, as drive ')[0]) -replace 'Open, read-only, as drive ', ''
& $shot -ProcessId $script:AppPid -Title "Restore from backup" -Out (Join-Path $S "16b-restore.png") | Out-Null
if ((Get-Content "$vdrive\important.txt") -ne "back me up") { throw "the earlier version is not there" }
$written = $true
try { Set-Content "$vdrive\important.txt" "x" -ErrorAction Stop } catch { $written = $false }
if ($written) { throw "an earlier version could be changed" }
Click $restore "Close"
Wait-Until { -not ((Texts $restore) -match '^Open, read-only') } "version closed"
if (Test-Path "$vdrive\") { throw "the drive is still there" }
Click $restore "Done"
# Back to the main window, as a click with the mouse would do.
$main.SetFocus(); Start-Sleep -Milliseconds 500

Step "locking backs up automatically"
$inBackup = @(Get-ChildItem "$dest\d" -Recurse -File).Count
$main.FindAll($TS::Descendants, $unlock)[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
$u = Get-Win "Unlock vault"
Set-Text (Get-Edits $u)[0] $PW
Click $u "Unlock"
Wait-Until { (Texts $main) -match '^Unlocked as drive' } "unlocked to add a file"
Set-Content "$(Drive $main)\added later.txt" "back me up on locking" -Encoding ascii
Start-Sleep -Milliseconds 500
$lockName = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "Lock")
$locks = $main.FindAll($TS::Descendants, $lockName)
if ($locks.Count -ne 1) { throw "expected one Lock button, found $($locks.Count)" }
$locks[0].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Wait-Until { -not ((Texts $main) -match '^Unlocked as drive') } "locked"
Wait-Until { -not ((Texts $main) -contains "Backing up…") -and @(Get-ChildItem "$dest\d" -Recurse -File).Count -gt $inBackup } "backed up on locking" 60000

Step "new recovery key"
function Toggle($root, $name) { (Find-Named $root $name).GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle() }
function Shown-Key($root) { (@((Texts $root) -match '^([0-9A-Z]{4}-){6}[0-9A-Z]{4}$') -join "-") }
Open-Menu
Click $main "Replace keys…"
$keys = Get-Win "Replace keys"
Set-Text (Get-Edits $keys)[0] "wrong password"
Send-Key $keys "Enter"
Wait-Until { (Texts $keys) -match 'password is not correct' } "wrong password refused"
Set-Text (Get-Edits $keys)[0] $PW
& $shot -ProcessId $script:AppPid -Title "Replace keys" -Out (Join-Path $S "17-keys.png") | Out-Null
Send-Key $keys "Enter"
Wait-Until { (Texts $keys) -contains "Save your new recovery key" } "new recovery key shown"
$first = Shown-Key $keys
if ($first.Length -ne 69) { throw "no recovery key shown: '$first'" }
& $shot -ProcessId $script:AppPid -Title "Replace keys" -Out (Join-Path $S "18-keys-recovery.png") | Out-Null

Step "Exit is refused until the new recovery key is saved"
Click-Tray "Exit"
$boxName = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "File Locker is not done yet")
Wait-Until { $script:box = $keys.FindFirst($TS::Children, $boxName); $null -ne $script:box } "exit warning"
[Native]::PostMessageW([IntPtr]$script:box.Current.NativeWindowHandle, 0x111, [IntPtr]2, [IntPtr]::Zero) | Out-Null
Start-Sleep -Milliseconds 500
if ($proc.HasExited) { throw "File Locker exited and the recovery key is lost" }
Toggle $keys "I saved my recovery key somewhere safe"
Click $keys "Finish"

Step "replace all keys"
$NEWPW = "NewHorse4242"
$before = Get-ChildItem "$vaults\Second Vault\d" -Recurse -File | ForEach-Object { $_.Name }
Open-Menu
Click $main "Replace keys…"
$keys = Get-Win "Replace keys"
Toggle $keys "Someone may know my password or recovery key"
Wait-Until { (Texts $keys) -contains "Confirm new password" } "new password fields"
$e = Get-Edits $keys
Set-Text $e[0] $PW
Set-Text $e[1] $NEWPW
Set-Text $e[2] $NEWPW
& $shot -ProcessId $script:AppPid -Title "Replace keys" -Out (Join-Path $S "19-keys-all.png") | Out-Null
Click $keys "Replace"
Wait-Until { (Texts $keys) -contains "Save your new recovery key" } "keys replaced" 60000
$second = Shown-Key $keys
if ($second.Length -ne 69 -or $second -eq $first) { throw "no new recovery key: '$second'" }
& $shot -ProcessId $script:AppPid -Title "Replace keys" -Out (Join-Path $S "20-keys-done.png") | Out-Null
Toggle $keys "I saved my recovery key somewhere safe"
Click $keys "Finish"
Wait-Until { (Texts $main) -match 'backup still has the old keys' } "outdated backup mentioned"
& $shot -ProcessId $script:AppPid -Title "File Locker" -Out (Join-Path $S "21-main-old-backup.png") | Out-Null
$after = Get-ChildItem "$vaults\Second Vault\d" -Recurse -File | ForEach-Object { $_.Name }
if ($after.Count -ne $before.Count -or ($after | Where-Object { $before -contains $_ })) { throw "old files are left" }

Step "test the recovery key"
Open-Menu
Click $main "Test recovery key…"
$tk = Get-Win "Test recovery key"
Wait-Until { (Texts $tk) -match 'was not tested yet' } "not tested yet"
$e = Get-Edits $tk
Set-Text $e[0] $first
Click $tk "Test"
Wait-Until { (Texts $tk) -match 'only the newest recovery key works' } "replaced key refused"
Set-Text $e[0] ($second.Substring(0, 60))
Send-Key $tk "Enter"
Wait-Until { (Texts $tk) -match 'not a valid recovery key' } "half a key refused"
Set-Text $e[0] ($second.ToLower().Replace("-", " "))
Click $tk "Test"
Wait-Until { (Texts $tk) -match 'This recovery key works' } "recovery key works"
Wait-Until { (Texts $tk) -match 'last worked on' } "date of the test shown"
if ($e[0].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value -ne "") { throw "the key stays on the screen" }
& $shot -ProcessId $script:AppPid -Title "Test recovery key" -Out (Join-Path $S "21b-test-key.png") | Out-Null
Click $tk "Close"
$main.SetFocus(); Start-Sleep -Milliseconds 500

Step "the vault opens with the new password only, and its file is there"
$unlock = New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, "Unlock")
$main.FindAll($TS::Descendants, $unlock)[1].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
$u = Get-Win "Unlock vault"
Set-Text (Get-Edits $u)[0] $PW
Click $u "Unlock"
Wait-Until { (Texts $u) -match 'password is not correct' } "old password refused"
Set-Text (Get-Edits $u)[0] $NEWPW
Click $u "Unlock"
Wait-Until { (Texts $main) -match '^Unlocked as drive' } "unlocked with the new password"
if ((Get-Content "$(Drive $main)\important.txt") -ne "overwritten by mistake") { throw "the file changed" }

Step "Exit locks everything and ends the process"
Click-Tray "Exit"
Wait-Until { $proc.HasExited } "process ended"

Write-Host "ALL GUI CHECKS (2) PASSED"

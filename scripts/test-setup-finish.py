"""Run the production [Code] in an isolated, non-elevated Inno wizard (#845)."""
import ctypes as ct
from ctypes import wintypes as wt
from pathlib import Path
import subprocess
import sys
import tempfile
import time

user = ct.WinDLL("user32")
callback = ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
user.GetWindowThreadProcessId.argtypes = [wt.HWND, ct.POINTER(wt.DWORD)]
user.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ct.c_int]
user.GetDlgItem.argtypes = [wt.HWND, ct.c_int]
user.GetDlgItem.restype = wt.HWND


def acknowledge_failure(pid):
    # Inno's loader creates a child process. Do not depend on reading text
    # across processes or touch dialogs outside the in-progress test wizard.
    seen = False

    @callback
    def dialog(hwnd, _):
        nonlocal seen
        owner = wt.DWORD()
        user.GetWindowThreadProcessId(hwnd, ct.byref(owner))
        if owner.value != pid:
            return True
        name = ct.create_unicode_buffer(128)
        user.GetClassNameW(hwnd, name, len(name))
        if name.value == "#32770":
            ok = user.GetDlgItem(hwnd, 1)
            if ok:
                seen = bool(user.PostMessageW(ok, 0x00F5, 0, 0))  # BM_CLICK
                return not seen
        return True

    user.EnumWindows(dialog, 0)
    return seen


FIXTURE = r"""
[Setup]
AppName=NekodropWizardFixture845
AppVersion=1
DefaultDirName={tmp}\fixture845
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=lowest
Uninstallable=no
OutputDir=.
OutputBaseFilename=WizardFixture
[CustomMessages]
Installing=Testing
Failed=FixtureFailure845: %1 (%2)
ServiceDisabled=Disabled
[Files]
Source: "install.ps1"; DestDir: "{tmp}\nekodrop-stage"
[Code]
"""
PAGES = """
function FixtureProcessId: LongWord;
  external 'GetCurrentProcessId@kernel32.dll stdcall';

procedure CurPageChanged(CurPageID: Integer);
begin
  Log('Fixture845: page ' + IntToStr(CurPageID));
  if CurPageID = wpInstalling then
    SaveStringToFile('FIXTURE_PID', IntToStr(FixtureProcessId), False);
  if CurPageID = wpFinished then
    Log('Fixture845: reached wpFinished');
  // Inno can show the Ready page if all earlier pages are disabled.
  if (CurPageID <> wpInstalling) and (CurPageID <> wpPreparing) then
    PostMessage(WizardForm.NextButton.Handle, $00F5, 0, 0);
end;
"""


def run(root, failure):
    log = root / "wizard.log"
    cmd = [str(root / "WizardFixture.exe"), "/SP-", "/NORESTART", f"/LOG={log}"]
    marker = root / "wizard.pid"
    marker.unlink(missing_ok=True)
    proc = subprocess.Popen(cmd, cwd=root)
    deadline = time.monotonic() + 40
    seen = False
    try:
        while proc.poll() is None:
            if time.monotonic() > deadline:
                raise TimeoutError("Wizard did not close")
            if failure and not seen and marker.exists():
                pid = marker.read_text(encoding="ascii").strip()
                if pid.isdecimal():
                    seen = acknowledge_failure(int(pid))
            time.sleep(0.15)
    finally:
        if proc.poll() is None:
            print(f"Timed out: pid_saved={marker.exists()}, error_dialog={seen}", flush=True)
            if log.exists():
                print(ascii(log.read_bytes()[-5000:].decode("utf-8-sig", "replace")), flush=True)
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], check=False)
            proc.wait(timeout=10)
    finished = b"Fixture845: reached wpFinished" in log.read_bytes().replace(b"\0", b"")
    print(f"component_failure={failure} error_dialog={seen} wpFinished={finished} exit={proc.returncode}")
    assert (seen, finished, proc.returncode) == (failure, not failure, int(failure))


code = Path("installer/nekodrop.iss").read_text(encoding="utf-8-sig").split("[Code]", 1)[1]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    # Only the component process is a stub. Never install a client, service or driver.
    for failure in (True, False):
        (root / "install.ps1").write_text("exit 23\n" if failure else "exit 0\n", encoding="ascii")
        fixture = FIXTURE.replace("FIXTURE_TARGET", str(root / "app"))
        pages = PAGES.replace("FIXTURE_PID", str(root / "wizard.pid").replace("'", "''"))
        (root / "test.iss").write_text(fixture + code + pages, encoding="utf-8-sig")
        subprocess.run([sys.argv[1], "/Q", "test.iss"], cwd=root, check=True)
        run(root, failure)

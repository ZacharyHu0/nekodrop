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
user.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ct.c_int]
user.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ct.c_int]
user.EnumChildWindows.argtypes = [wt.HWND, callback, wt.LPARAM]


def acknowledge_failure():
    # Only click OK in the dialog containing this fixture's unique marker.
    seen = False

    @callback
    def visit(hwnd, _):
        nonlocal seen
        text = ct.create_unicode_buffer(1024)
        user.GetWindowTextW(hwnd, text, len(text))
        if "FixtureFailure845" in text.value:
            seen = True
        return True

    @callback
    def dialog(hwnd, _):
        name = ct.create_unicode_buffer(128)
        user.GetClassNameW(hwnd, name, len(name))
        if name.value == "#32770":
            user.EnumChildWindows(hwnd, visit, 0)
            if seen:
                user.PostMessageW(hwnd, 0x0111, 1, 0)  # WM_COMMAND / IDOK
                return False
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
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpFinished then begin
    Log('Fixture845: reached wpFinished');
    PostMessage(WizardForm.NextButton.Handle, $00F5, 0, 0);
  end;
end;
"""


def run(root, failure):
    log = root / "wizard.log"
    cmd = [str(root / "WizardFixture.exe"), "/SP-", "/NORESTART", f"/LOG={log}"]
    proc = subprocess.Popen(cmd, cwd=root)
    deadline = time.monotonic() + 40
    seen = False
    try:
        while proc.poll() is None:
            if time.monotonic() > deadline:
                raise TimeoutError("Wizard did not close")
            if not seen:
                seen = acknowledge_failure()
            time.sleep(0.15)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    finished = b"Fixture845: reached wpFinished" in log.read_bytes().replace(b"\0", b"")
    print(f"component_failure={failure} error_dialog={seen} wpFinished={finished} exit={proc.returncode}")
    assert (seen, finished, proc.returncode) == (failure, not failure, int(failure))


code = Path("installer/nekodrop.iss").read_text(encoding="utf-8-sig").split("[Code]", 1)[1]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    # Only the component process is a stub. Never install a client, service or driver.
    for failure in (True, False):
        (root / "install.ps1").write_text("exit 23\n" if failure else "exit 0\n", encoding="ascii")
        (root / "test.iss").write_text(FIXTURE + code + PAGES, encoding="utf-8-sig")
        subprocess.run([sys.argv[1], "/Q", "test.iss"], cwd=root, check=True)
        run(root, failure)

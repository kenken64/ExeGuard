# ExeGuard — Windows 11 / .NET 10

## Important security limitation
This is a **launcher + NTFS permission-lock proof of concept**, NOT a Windows
execution-blocking product. While a target is *locked*, standard Users cannot
execute it directly. VALORANT stays readable for game verification. Before registering (or after
any `allow`) the target runs normally when double-clicked; the file **owner and
administrators can always change its ACLs back themselves** (e.g. Explorer →
Properties → Security for a file in your own folder); a copy of the EXE made
before locking is unaffected; closing the ExeGuard window/console can prevent
expiry termination/revocation; a spawned child may escape process-tree tracking.
The per-user catalog in LocalAppData is not tamper-resistant. A separate
Windows startup task restores the locks after a restart. It cannot enforce
timer expiry while the launcher is closed.
Do not use for parental control, kiosk enforcement, or adversarial
administrator protection.

## Build
Install .NET 10 SDK on Windows, then:

    dotnet publish src/ExeGuard/ExeGuard.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish
    dotnet publish src/ExeGuard.Gui/ExeGuard.Gui.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish-gui
    dotnet publish src/HelloWorld/HelloWorld.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish-hello

To produce `dist/ExeGuard-Setup.exe`, install Inno Setup 6 and run:

    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\ExeGuard.iss

## GitHub releases

Download the [latest installer or portable ZIP](https://github.com/kenken64/ExeGuard/releases/latest).
Each push to `main` runs **Build and release ExeGuard**. After the Windows tests and
packaging pass, the workflow tags the tested commit and publishes the downloads.
No manual tag is needed.

The version in `src/Directory.Build.props` sets the minimum for a new release.
If that version has shipped, the workflow increments the latest patch number.
The app and installer use the selected version. Rerunning a tagged commit reuses
its release and fills in missing downloads. Pushing a `vMAJOR.MINOR.PATCH` tag
still builds that specific version.

## Usage
Open the installed ExeGuard Command Prompt shortcut:

    ExeGuard register "C:\Games\Example\game.exe"
    ExeGuard register "C:\Games\Second\another.exe"
    ExeGuard status
    ExeGuard enable-startup-lock
    ExeGuard run 15 "C:\Games\Example\game.exe"
    ExeGuard unlock "C:\Games\Second\another.exe"
    ExeGuard lock "C:\Games\Second\another.exe"
    ExeGuard unlock-all
    ExeGuard lock-all
    ExeGuard remove "C:\Games\Second\another.exe"
    ExeGuard change-passcode

The first registration creates the master passcode. Each subsequent registration
requires it. With one registered EXE you can still use `ExeGuard run 15`.
With multiple EXEs, supply the full path for individual actions. Use separate
consoles to run multiple timers. Commands targeting a file with an active
timer in a different window report it as busy. Stop it in its original window.

The launcher requests a passcode, grants execute permission and verifies SHA-256.
For ordinary EXEs it starts the program in a private Windows job. The timer
continues if the first process exits while its children are still running.
ExeGuard ends the job at expiry or Stop and requests a new lock. Keep the
ExeGuard window/console open for the whole session.

## Automatic locking at Windows startup

**Run**, **Unlock** and **Unlock All** grant access only until the next lock
or Windows startup. A restart ends timed access even if time was left.
Simply closing and reopening ExeGuard does not end a manual unlock.

- **Upgrading from an older build?** Check the paths, then click **Lock All**
  to lock them now and enable startup protection. To keep current access
  until the next boot, run `ExeGuard enable-startup-lock` instead. Approve
  the Windows prompts. Confirm the startup indicator or check each file
  with `ExeGuard status`.
- New registrations enroll automatically. Before granting access, the
  published GUI and CLI require a working startup task. Windows administrator
  approval covers both enrollment and the permission change. Use an ordinary
  EXE on a fixed local NTFS drive without hard links or symbolic links.
- The task **ExeGuard - Lock registered applications at startup** runs as
  SYSTEM at boot, including on battery. It uses a protected copy in
  `%ProgramFiles%\ExeGuard Startup`. It reads approved paths and NTFS file
  IDs from `HKLM\SOFTWARE\ExeGuard\StartupLocks`. It never opens a user's
  passcode catalog, grants access or starts the registered programs.
- The task runs when Task Scheduler starts. Access may still be possible
  before it completes. An unavailable drive, a disabled task or a replaced
  file can prevent recovery. A nonzero **Last Run Result** indicates an
  error. Use **Refresh** to check actual permissions. Check any changed
  EXE before removing and registering it again.
- **Remove** clears the file's startup entry. Administrator recovery with
  `ExeGuard allow` also clears that entry. These permissions and startup
  entries apply to the whole computer, even if several users registered
  the same path.
- Remove applications before uninstalling if you want them unlocked.
  Uninstalling deletes the startup task, its worker and its entries.
  It leaves NTFS permissions in place. For a portable installation, run
  `ExeGuard --uninstall-startup-lock` from an administrator console to
  remove the machine-wide startup feature.

## VALORANT updates and repairs

Use the current GUI on the PC with the game installed. Open it under the
original Windows account, close Riot Client and click **Lock now** on
the registered shipping EXE. Check for **Updates blocked** in Access
controls. Use **Refresh** after any cancellation. If Riot already replaced
the EXE, use **Review update** instead.

- The background task holds the registered game file open for reading only.
  Normal writes, replacement and deletion fail while locked and during
  a timed run. Riot Client can still read the file. The task runs outside
  the GUI and startup recovery requests a fresh handle at boot.
- To install a patch, use **Unlock** with the master passcode, let Riot
  finish the update, exit Riot Client, then click **Review update**.
  ExeGuard locks the current file before asking you to approve the new
  SHA-256. Only approve updates you trust. Declining keeps the old hash
  and the file locked. The CLI equivalent is `ExeGuard review-update`.
- This is a file lock. A different path, a separate copy, an administrator,
  a stopped task or a replacement before startup recovery can bypass it.
  A replacement may be runnable until locked. An interrupted repair may
  need to finish with the file unlocked. No AppLocker policy is installed.

## Activity history

**History** shows recent ExeGuard actions by time, file and Windows account.
The CLI supports `ExeGuard history [path-to-exe]`. Actions are stored locally in
%LOCALAPPDATA%\ExeGuard\activity.jsonl. Boot and worker events are stored
in %ProgramFiles%\ExeGuard Startup\startup.jsonl. Each log rotates at 1 MiB
and retains one previous file. No passcodes are logged.

For direct attempts, select the file in **History**, click **Enable monitoring**
and approve Windows elevation. This enables PC-wide File System failure
auditing and adds a failed-execute audit rule on the selected file. Other
existing audit rules may also produce Windows events. **Blocked attempts**
opens an administrator view of matching Windows Security 4656 failure
events. It shows up to 500 matches from the latest 10,000 failures.
The CLI supports monitor-on, monitor-off and attempts (administrator).
Windows can deny a launch before emitting a matching event. A denied
execute request can come from software, so it does not prove a person
clicked Play. Stop monitoring removes the rule added by ExeGuard and
leaves machine audit policy and historical events in place.

## Timed access for VALORANT

Select your existing registration for `VALORANT-Win64-Shipping.exe` in the list.

1. Close any game already in progress. Riot Client can stay open.
2. Enter the current passcode and duration, click **Run** and approve the
   Windows prompt. The countdown begins once the registered file is verified.
3. Use **Play** in [Riot Client](https://support.riotgames.com/en-us/riot/client/riot-client-faq).
   Keep ExeGuard open. The timer continues if the game exits or restarts.
4. At expiry or **Stop**, approve the prompt to lock the EXE again.
   If the game is still open, close it manually. A file lock blocks future
   launches and cannot by itself stop a running process.

Both the GUI and CLI recognize `VALORANT-Win64-Shipping.exe` and `VALORANT.exe`
as externally launched targets. ExeGuard attempts to stop only instances of
the exact registered file started in the current Windows session during the
timer. Earlier instances, other paths, Riot Client and Vanguard are left
alone. If the registered EXE is a launcher stub or Windows denies process
access, the game may continue running. The passcode, file check and Windows
permissions still apply. **Unlock** gives untimed access.

## GUI usage
Open **ExeGuard** from the Start menu or run the standalone `ExeGuardGui.exe`.
1. Click **Add EXE** and select one or more programs. The first time, set and
   confirm a master passcode of at least eight characters. For later additions,
   enter the same master passcode. Each new file is registered and locked
   independently. Existing applications can stay locked.
2. Select a row. Check the path below the list, especially for EXEs with the
   same name. Enter the master passcode in **Access controls** or when prompted.
3. To run two sessions, set the first row's minutes and click **Run**. Select
   the second row and repeat with its own duration. The **Time left** column
   shows each countdown. ExeGuard saves the last duration used per EXE.

Use **Show** or **Hide** beside any passcode field. Fields block copying
and cutting, re-mask on focus leaving the window and clear on submission. Approve
the Windows administrator prompt for each permission change. Check the log
and **Refresh** after any cancellation. A failed operation on one EXE does
not undo successful operations on other files.

| Action | Result |
| --- | --- |
| **Unlock** | Restores direct access without starting a timer. Access ends at the next lock or Windows startup. |
| **Lock now** | Restricts direct access again. During a timed session it stops the session immediately without asking for the passcode again. |
| **Run** | Starts timed access. ExeGuard requests a new lock on expiry, Stop or when an ordinary program and its children have exited. |
| **Stop** | Ends only the selected session and requests a new lock. |
| **Lock All** | Stops every timer in this window and locks the registered EXEs. |
| **Unlock All** | Unlocks idle EXEs. Active timed sessions keep their original deadlines and re-lock normally. |
| **Remove** | Requires the master passcode and confirmation. Restores access before removing an entry. The EXE stays on disk. |
| **Change passcode** | Requires the current master passcode and applies the new one to all registrations. |

**Unlock** and **Run** check the passcode before requesting access. Since the
lock also blocks reading, ExeGuard checks the registered SHA-256 after access
is granted. If verification fails, approve the second prompt to lock the file
again. Check **Refresh** to confirm the resulting permission.

## Upgrades, passcodes and recovery

The GUI and CLI share `%LOCALAPPDATA%\ExeGuard\config.json`. It contains the
list of paths, SHA-256 hashes and durations plus one salted master passcode
hash and iteration count. Open the new GUI under the original Windows account.
It reads a legacy single registration even if the EXE is locked. The original
passcode becomes the master passcode. The first configuration change writes
the new list format atomically. Update both the CLI and GUI if you use both.
An old version can overwrite the list if you register through it.

- Removing the final application leaves the master passcode in place. Use
  **Change passcode** to replace it even if the list is empty.
- If an EXE is missing, only forget its entry if you no longer need it.
  ExeGuard cannot clear a lock on a disconnected file.
- An **incorrect passcode** leaves permissions unchanged. Check the selected
  account and target before retrying.
- If the **configuration is missing or damaged**, the Windows lock can remain
  in effect. Restore a valid backup of that account's `config.json` and click
  **Refresh**. A damaged hash that still has the expected format can
  look like a wrong passcode.
- If you **lost the passcode or have no usable backup**, a Windows administrator
  can restore access using the existing `ExeGuard allow` command below with
  the exact path to the affected EXE. This grants direct access to Users.
  The command does not reset the master passcode. Recover access to each
  affected EXE before replacing a damaged or unusable configuration.

## Execute-permission lock and the Windows admin prompt
Registering a target also **locks** it. ExeGuard denies execution and data
reads to BUILTIN\Users on ordinary EXEs and denies execution on VALORANT.
The lock leaves permission and attribute checks available. Legacy RX
denials are migrated by the administrator helper.
While locked, double-clicking the EXE as a standard user fails with
"Access is denied". **Run** and **Unlock** request access after verifying
the ExeGuard passcode. When elevation is needed, ExeGuard relaunches a hidden
helper with the `runas` verb, so **Windows
itself** asks for administrator approval (if you are signed in as a standard
user, it asks for an administrator password; if you sign in as an administrator,
Windows 11 shows a Yes/No consent prompt unless your UAC policy is set to
"Prompt for credentials"). ExeGuard never sees, asks for, or stores your
Windows password. At expiry/stop, ExeGuard kills the process tree and revokes
the permission again (another Windows prompt — if you decline it, the target
stays allowed and ExeGuard warns you to use **Lock now**).

Manual equivalents (each triggers the same Windows prompt):

    ExeGuard allow "C:\path\target.exe"   (grant execute to Users)
    ExeGuard deny  "C:\path\target.exe"   (revoke execute for Users)

`ExeGuard status` and the GUI show the execute permission as `Locked`,
`Allowed`, `Default/inherited` or `Unknown`. Re-registering a locked target
fails because ExeGuard cannot read it to calculate the hash.

## HelloWorld test target
`HelloWorld.exe` is a harmless test program (prints "Hello, World!" and a tick every
5 seconds, then stays running). It is included in the installer
(`C:\Program Files\ExeGuard\HelloWorld.exe`) and in the release
`ExeGuard-Portable.zip` / standalone release asset. To test end-to-end:

1. Use **Add EXE** to select `HelloWorld.exe`, enter the master passcode
   and approve the Windows admin prompt. Status now shows the target **Locked**;
   double-clicking `HelloWorld.exe` directly now fails with Access denied
   (for standard Users — if the file is in your own folder you are its owner
   and can restore its ACL yourself in Explorer; the installed
   `Program Files` copy is the stricter test).
2. Try **Unlock** with an incorrect passcode. Confirm the file remains locked.
   Enter the correct passcode and click **Unlock**. Approve the Windows prompt.
   Verify **Allowed**, no countdown and no new HelloWorld process. Close
   ExeGuard and double-click HelloWorld to confirm it runs directly. Close
   HelloWorld, reopen ExeGuard and use the passcode with **Lock now**.
3. Enter the passcode, set **1 minute**, **Run**, approve the Windows prompt.
   HelloWorld starts ticking; at expiry ExeGuard terminates it and locks it
   again (approve the prompt). Try **Stop** and **Lock now** too.

## Production roadmap
1. Replace console runner with a persistent Windows Service and authenticated named-pipe IPC.
2. Enforce timer expiry independently of the launcher. Keep the startup lock as a fallback.
3. Use a Windows-supported execution-control policy (App Control for Business / WDAC),
   test policy deployment, rollback and recovery in a VM. Do not rely on filenames alone.
4. Add signed binary identity verification and protected policy configuration.
5. Harden the desktop UI (GUI included), add tests, audit logging, installer signing, and policy tests.
6. For administrator-resistant deployments, centrally manage WDAC, Secure Boot, BitLocker,
   and administrator privileges; local admin + physical access cannot be absolutely defeated.

## Notes
- After publishing HelloWorld, run `dotnet run --project tests/MultiAppSmoke -c Release -- publish-hello/HelloWorld.exe`.
  This tests two temporary copies with real NTFS permissions, a legacy
  registration, simultaneous timers, passcode changes, removal, the Windows
  boot trigger and recovery against original and replaced files. It uses
  the test account's file ownership in place of an interactive UAC prompt.
- Run `dotnet run --project tests/TimedSessionSmoke -c Release` on Windows to
  exercise a launcher handoff and a simulated external game start. The test
  uses its own executable and does not touch real registrations or ACLs.
- PBKDF2-SHA256 with 600,000 iterations and a random salt is used for passcode verification.
- No passwords are written in plaintext to the configuration file.
- The CLI and GUI were built and smoke-tested locally: GUI register/run/stop and
  1-minute expiry termination of HelloWorld, plus (for the permission lock) the
  exact `icacls` deny/grant commands verified to block/restore direct launch and
  `status` reporting Locked/Allowed correctly in both states. The interactive
  Windows UAC prompt itself is standard `runas` elevation and must be approved
  by a human at the desktop; the GitHub Actions workflow builds the installer
  and release assets from the same sources.

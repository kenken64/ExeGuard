# ExeGuard — Windows 11 / .NET 10

## Important security limitation
This is a **launcher + NTFS permission-lock proof of concept**, NOT a Windows
execution-blocking product. While a target is *locked*, standard Users cannot
read/execute it directly (explicit Deny ACE), but: before registering (or after
any `allow`) the target runs normally when double-clicked; the file **owner and
administrators can always change its ACLs back themselves** (e.g. Explorer →
Properties → Security for a file in your own folder); a copy of the EXE made
before locking is unaffected; closing the ExeGuard window/console can prevent
expiry termination/revocation; a spawned child may escape process-tree tracking.
Configuration is stored in per-user LocalAppData and is not tamper-resistant.
Do not use for parental control, kiosk enforcement, or adversarial
administrator protection.

## Build
Install .NET 10 SDK on Windows, then:

    dotnet publish src/ExeGuard/ExeGuard.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish
    dotnet publish src/ExeGuard.Gui/ExeGuard.Gui.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish-gui
    dotnet publish src/HelloWorld/HelloWorld.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish-hello

To produce `dist/ExeGuard-Setup.exe`, install Inno Setup 6 and run:

    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\ExeGuard.iss

Alternatively, push this repository to GitHub and run the **Build Windows installer** workflow.
Download the `ExeGuard-Setup` workflow artifact.

## Usage
Open the installed ExeGuard Command Prompt shortcut:

    ExeGuard register "C:\Games\Example\game.exe"
    ExeGuard status
    ExeGuard run 15

The launcher requests a passcode, grants execute permission and verifies SHA-256.
For ordinary EXEs it starts the program in a private Windows job. The timer
continues if the first process exits while its children are still running.
ExeGuard ends the job at expiry or Stop and requests a new lock. Keep the
ExeGuard window/console open for the whole session.

## Timed access for VALORANT

Use the existing registration for `VALORANT-Win64-Shipping.exe`. If you are
updating, replace only `ExeGuardGui.exe` and use the same Windows account.

1. Close any game already in progress. Riot Client can stay open.
2. Enter the current passcode and duration, click **Run** and approve the
   Windows prompt. The countdown begins once the registered file is verified.
3. Use **Play** in [Riot Client](https://support.riotgames.com/en-us/riot/client/riot-client-faq).
   Keep ExeGuard open. The timer continues if the game exits or restarts.
4. At expiry or **Stop and lock**, approve the prompt to lock the EXE again.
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
For a new registration, browse to an EXE, enter and confirm a passcode of at
least 8 characters, then click **Register**. This locks the EXE. ExeGuard
stores one registration per Windows account. Unlock the old EXE before
registering a different one.

For an existing registration, check the target path and enter the current
passcode in **Registered EXE**. Approve the Windows administrator prompts.
The passcode fields block copying and cutting. Clicking **Unlock** clears
all three fields, including after a failed attempt. The saved hash stays
in place for future use.

| Action | Result |
| --- | --- |
| **Unlock** | Restores direct access without launching the EXE or starting a timer. Access continues after closing ExeGuard. |
| **Lock now** | Restricts direct access again. During a timed session it stops the session immediately without asking for the passcode again. |
| **Run** | Starts timed access. ExeGuard requests a new lock on expiry, Stop or when an ordinary program and its children have exited. |
| **Stop / Terminate now** | Ends the session and requests a new lock. For VALORANT this button reads **Stop and lock**. |

**Unlock** and **Run** check the passcode before requesting access. Since the
lock also blocks reading, ExeGuard checks the registered SHA-256 after access
is granted. If verification fails, approve the second prompt to lock the file
again. Check **Refresh status** to confirm the resulting permission.

## Upgrades, passcodes and recovery

The GUI and CLI share `%LOCALAPPDATA%\ExeGuard\config.json`. It contains the
registered path, EXE hash, salt, iteration count and passcode hash. Replacing
`ExeGuardGui.exe` keeps this registration. On a machine with a locked EXE,
open the updated GUI under the original Windows account and use **Unlock**.
Leave the registered EXE and its configuration in place.

- To **change a passcode**, unlock with the existing passcode, then enter and
  confirm a new one under **Register**. Registering locks the EXE again.
- An **incorrect passcode** leaves permissions unchanged. Check the selected
  account and target before retrying.
- If the **configuration is missing or damaged**, the Windows lock can remain
  in effect. Restore a valid backup of that account's `config.json` and click
  **Refresh status**. A damaged hash that still has the expected format can
  look like a wrong passcode.
- If you **lost the passcode or have no usable backup**, a Windows administrator
  can restore access using the existing `ExeGuard allow` command below with
  the exact path to the affected EXE. This grants direct access to Users.
  Verify the file before registering it again with a new passcode.

## Execute-permission lock and the Windows admin prompt
Registering a target also **locks** it: ExeGuard adds an explicit `Deny RX`
(read+execute) ACE for `BUILTIN\Users` on the EXE (NTFS only, via `icacls`).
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

1. GUI: **Browse** to `HelloWorld.exe`, set a passcode (8+ chars), **Register**,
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
2. Add service-side timer persistence and recovery after reboot; terminate sessions at expiry.
3. Use a Windows-supported execution-control policy (App Control for Business / WDAC),
   test policy deployment, rollback and recovery in a VM. Do not rely on filenames alone.
4. Add signed binary identity verification and protected policy configuration.
5. Harden the desktop UI (GUI included), add tests, audit logging, installer signing, and policy tests.
6. For administrator-resistant deployments, centrally manage WDAC, Secure Boot, BitLocker,
   and administrator privileges; local admin + physical access cannot be absolutely defeated.

## Notes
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

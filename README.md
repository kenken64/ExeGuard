# ExeGuard MVP — Windows 11 / .NET 10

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

The launcher requests a passcode, grants execute permission, verifies SHA-256,
starts the process, waits up to the chosen minutes, then — at expiry or stop —
terminates the process tree and revokes execute permission again. Keep the
ExeGuard window/console open for the whole session.

## GUI usage
Open the installed **ExeGuard** Start-menu shortcut (`ExeGuardGui.exe`). Browse to an
`.exe`, set a passcode, click **Register**, then enter the passcode and minutes and
click **Run**. A countdown shows the time remaining; **Stop / Terminate now** kills the
process tree immediately; **Lock now (revoke execute)** re-locks the target (with the
passcode, or immediately if a session is running). Passcode boxes cannot be copied to
the clipboard (Ctrl+C/Ctrl+X are blocked) and are cleared whenever a session
stops/terminates/expires or an attempt fails. The GUI uses a Sonique-style
skin (brushed-metal bezel, green LCD screen, glossy buttons; borderless and
draggable by its top bezel, with round minimize/close buttons). The GUI uses the same
`%LocalAppData%\ExeGuard\config.json` as the CLI, so registrations are shared.

## Execute-permission lock and the Windows admin prompt
Registering a target also **locks** it: ExeGuard adds an explicit `Deny RX`
(read+execute) ACE for `BUILTIN\Users` on the EXE (NTFS only, via `icacls`).
While locked, double-clicking the EXE as a standard user fails with
"Access is denied". **Run** reverses this — but only after the ExeGuard
passcode checks out, and only through the standard Windows elevation prompt:
ExeGuard relaunches a tiny hidden helper with the `runas` verb, so **Windows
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

`ExeGuard status` / the GUI status box shows `Execute permission: Locked /
Allowed / Default|Unknown`. Note: re-registering an already-locked target
fails (ExeGuard cannot read it to hash it) — unlock it first via **Run** with
the existing passcode, or an administrator running `ExeGuard allow`.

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
2. Enter the passcode, set **1 minute**, **Run**, approve the Windows prompt.
   HelloWorld starts ticking; at expiry ExeGuard terminates it and locks it
   again (approve the prompt). Try **Stop** and **Lock now** too.

## Production roadmap
1. Replace console runner with a persistent Windows Service and authenticated named-pipe IPC.
2. Add service-side timer persistence and recovery after reboot; terminate sessions at expiry.
3. Use a Windows-supported execution-control policy (App Control for Business / WDAC),
   test policy deployment, rollback and recovery in a VM. Do not rely on filenames alone.
4. Add signed binary identity verification and protected policy configuration.
5. Harden the desktop UI (MVP GUI included), add tests, audit logging, installer signing, and policy tests.
6. For administrator-resistant deployments, centrally manage WDAC, Secure Boot, BitLocker,
   and administrator privileges; local admin + physical access cannot be absolutely defeated.

## Notes
- PBKDF2-SHA256 with 600,000 iterations and a random salt is used for passcode verification.
- No passwords are written in plaintext to the configuration file.
- The CLI and GUI were built and smoke-tested locally: GUI register/run/stop and
  1-minute expiry termination of HelloWorld, plus (for the permission lock) the
  exact `icacls` deny/grant commands verified to block/restore direct launch and
  `status` reporting Locked/Allowed correctly in both states. The interactive
  Windows UAC prompt itself is standard `runas` elevation and must be approved
  by a human at the desktop; the GitHub Actions workflow builds the installer
  and release assets from the same sources.

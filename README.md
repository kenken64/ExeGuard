# ExeGuard MVP — Windows 11 / .NET 10

## Important security limitation
This is a **launcher-only proof of concept**, NOT a Windows execution-blocking product.
Users (including standard users) can bypass it by launching the target EXE directly.
Closing the ExeGuard console, logging out, or rebooting can prevent expiry termination.
A spawned child process may escape process-tree tracking. The target is checked before
launch, but time-of-check/time-of-use replacement remains possible. Configuration is
stored in per-user LocalAppData and is not tamper-resistant. Do not use for parental
control, kiosk enforcement, or adversarial administrator protection.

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

The launcher requests a passcode, verifies SHA-256, starts the process, waits up to
15 minutes, and requests process-tree termination on expiry. Keep the console open.

## GUI usage
Open the installed **ExeGuard** Start-menu shortcut (`ExeGuardGui.exe`). Browse to an
`.exe`, set a passcode, click **Register**, then enter the passcode and minutes and
click **Run**. A countdown shows the time remaining; **Stop / Terminate now** kills the
process tree immediately. The GUI uses the same `%LocalAppData%\ExeGuard\config.json`
as the CLI, so registrations are shared between them.

## HelloWorld test target
`HelloWorld.exe` is a harmless test program (prints "Hello, World!" and a tick every
5 seconds, then stays running). Register it to try ExeGuard end-to-end: run with
**1 minute** and watch HelloWorld get terminated at expiry. It is included in the
installer (`{app}\HelloWorld.exe`) and also published as the `HelloWorld-test`
workflow artifact / `dist\HelloWorld.exe` locally.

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
- The CLI and GUI were built and smoke-tested locally (register HelloWorld in the GUI,
  run it, and verify termination both via Stop and at 1-minute expiry); the GitHub
  Actions workflow builds the installer from the same sources.

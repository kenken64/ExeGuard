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

## Production roadmap
1. Replace console runner with a persistent Windows Service and authenticated named-pipe IPC.
2. Add service-side timer persistence and recovery after reboot; terminate sessions at expiry.
3. Use a Windows-supported execution-control policy (App Control for Business / WDAC),
   test policy deployment, rollback and recovery in a VM. Do not rely on filenames alone.
4. Add signed binary identity verification and protected policy configuration.
5. Implement a desktop UI, tests, audit logging, installer signing, and policy tests.
6. For administrator-resistant deployments, centrally manage WDAC, Secure Boot, BitLocker,
   and administrator privileges; local admin + physical access cannot be absolutely defeated.

## Notes
- PBKDF2-SHA256 with 600,000 iterations and a random salt is used for passcode verification.
- No passwords are written in plaintext to the configuration file.
- This source has not been compiled or runtime-tested in the authoring environment.

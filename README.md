# ProofReady

ProofReady helps you see what happened on a Windows PC. It reads the records that Windows already keeps and turns them into a page anyone can understand.

There are two tools:

- **PC report** checks the programs that are running now. Are they signed? Does Microsoft Defender say they are dangerous? Which websites are they connected to?
- **Forensic report** looks at the past. It shows which USB drives were connected, who signed in, which programs used the camera, and much more.

You don't need to install anything. It uses PowerShell 5.1, which comes with Windows. I test it on Windows 11. Each report is one HTML file on your PC. It opens without internet and is never uploaded.

> **Only use it on your own PC, or ask the owner first.** The reports contain private information.

## What the reports look like

These pictures use made-up data.

**Forensic report:** start with the things that are worth a look.

![Forensic report with six cards, such as a risky program and Tamper Protection is off](docs/images/worth-a-look.png)

**Difficult words** are explained in easy English.

![Pop-up that explains Tamper Protection with an example from daily life](docs/images/explain.png)

**Readiness:** see what your PC is recording, and what is missing.

![Readiness tab with a score of 6 of 10 questions](docs/images/readiness.png)

**PC report:** see which running programs you should check.

![PC report with one suspicious program that runs from the wrong folder](docs/images/pc-report.png)

## How to start

Download this repo, open the folder and double-click a file:

| File | What it does |
|---|---|
| `pc-report.bat` | Checks the running programs |
| `forensic-report.bat` | Makes the forensic report. Click **Yes** when Windows asks, then type how many days you want to look back |
| `update-bad-sites.bat` | Downloads the [HaGeZi](https://github.com/hagezi/dns-blocklists) lists of dangerous sites, so the PC report can compare your connections with them |
| `usb-file-log-on.bat` / `usb-file-log-off.bat` | Tells Windows to start or stop recording files used on USB drives |
| `forensic-settings-on.bat` / `forensic-settings-off.bat` | Tells Windows to start or stop recording which programs start, which tasks run and which websites are looked up |
| `test-warning.bat` | Starts a safe test program, so you can see what a warning looks like |

The two reports don't change your Windows settings. Only the `on` and `off` files do.

**New to security?** Open the LEARN tab in a report. It explains words like Tamper Protection, DNS and malware in easy English, with an example from daily life. You also find these explanations at the bottom of the pop-ups.

Two guides can help you:

- [How to read the report and explain it to someone](docs/how-to-read-the-report.md)
- `settings-guide.html` shows 13 useful Windows settings, step by step. Download it and open it in your browser.

## Is your PC ready?

After a problem, people often find out that Windows never recorded what they need. The READINESS tab shows this before it is too late. It asks 10 questions, such as "Which files were used on USB drives?" and "Who signed in, or tried to?"

| Answer | What it means |
|---|---|
| YES | Windows records this and has at least 30 days of it |
| PARTLY | Windows has less than 30 days, or only some of it |
| NO | Windows is not recording this. The report shows you how to turn it on |

You also get a score, such as "Ready for 6 of 10 questions". The score is about records. It doesn't tell you how safe your PC is.

## What it looks for

| Question | Where Windows keeps it | MITRE ATT&CK |
|---|---|---|
| Which USB drives were connected, and which files were used? | Partition/Diagnostic 1006, Security 4663, shortcut files | T1052.001, T1091 |
| Did sign-ins fail, and which program tried? | Security 4624, 4625 | T1110 |
| Did someone add or change an account? | Security 4720, 4724, 4726, 4732 | T1136.001 |
| Was something installed that starts by itself? | System 7045, Security 4698 | T1543.003, T1053.005 |
| Did someone turn off protection or recording? | Defender 5001, Security 4719, Tamper Protection | T1562.001, T1562.002 |
| Did someone clear the logs? | Security 1102, System 104 | T1070.001 |
| Did someone run a crack or keygen? | Security 4688, Application 1000, System 26 | T1204.002 |

## How it works

- **Events:** the script reads the Windows logs with .NET and counts the events with a little C#. This keeps it fast, even with more than 200,000 events.
- **Camera and microphone:** Windows 11 saves each use in a small database (`CapabilityAccessManager.db`). The report reads a copy of it, and also checks the registry and the camera log.
- **USB files:** when you open a file, Windows saves a shortcut with the number of the drive. The report compares that number and the time with the USB drives that were connected.
- **Programs:** the PC report checks the signature, the folder and the name of each program. It can also ask Defender to scan a file.
- **Missing records:** sometimes a log is off, too short or can't be read. Then the report tells you.

## What it can't do

- It doesn't replace your antivirus or a professional forensic tool. It only gives you a first look, and it doesn't copy the disk.
- It can't show files used on USB drives before you turned that recording on. Phones and some external hard disks are not recorded at all.
- "Read from USB" means a file was opened or copied. Windows doesn't say which one.
- It shows that a program used the camera or microphone, but not what was seen or heard. Windows only keeps this for a short time, sometimes only about a week.
- It finds cracks and keygens by their file name, so it can miss some or be wrong.
- Some parts only work when Windows is in English.
- Every PowerShell script leaves a small trace in the PowerShell log. On my PC, one forensic report added about 0.15 MB.

## Similar projects

These are bigger and made for professionals:

- [WELA](https://github.com/Yamato-Security/WELA) checks Windows log settings in much more detail.
- [Hayabusa](https://github.com/Yamato-Security/hayabusa) searches Windows logs for attacks with Sigma rules.
- [Live-Forensicator](https://github.com/Johnng007/Live-Forensicator) collects much more evidence. It also works on Linux and macOS.

ProofReady is smaller. It is for people who don't work in security and just want a clear answer.

## Privacy

Your reports stay on your PC, in the `reports` folder. They contain private information, so please don't put a real report online.

Found a security problem? Please read [SECURITY.md](SECURITY.md).

## For developers

You only need this part if you want to change the code.

Before you publish, run this check. It looks for private files, passwords and personal details:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\public_repo_audit.ps1 -Strict
```

If you use Python, run `python scripts/public_repo_audit.py --strict`. The check can miss things, so look at your changes yourself too. It can't read pictures, so it warns about each new one. Look at the picture first, then add its SHA-256 to `approved_pictures` in `scripts/audit_rules.json`. GitHub also runs it after each push, together with Gitleaks, CodeQL and PSScriptAnalyzer.

Git ignores the `reports` folder, so your reports are not uploaded with your code.

## Credits

Special thanks to **Sir Sana Ullah** for the guidance.

The lists of dangerous sites come from [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists). They are not part of this repo. You download them yourself with `update-bad-sites.bat`.

License: [MIT](LICENSE)

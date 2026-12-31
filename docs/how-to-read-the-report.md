# How to read the forensic report and explain it

Use this guide when you check someone else's PC.

## Before you start

1. **Ask the owner first.** If it is for work or study, get a yes in writing. The report shows file names, websites, Wi-Fi names and sign-ins.
2. Ask what happened, when it happened and who uses the PC. Write it down.
3. Look at the clock on the PC. If the time is wrong, write down how much.
4. If the police or a court may need this PC, stop and call a professional. Every program you run changes the evidence a little.
5. Run `forensic-report.bat` and click **Yes**. Choose enough days to go back to the day of the problem.

## Read the tabs in this order

| Step | Tab | What to ask |
|---|---|---|
| 1 | Top of the page | Did it run as administrator? Which logs are missing or too short? **If something is not in the report, it may still have happened.** |
| 2 | READINESS, SETTINGS | What was Windows recording, and since when? If the USB file log was off, an empty USB FILES tab proves nothing. |
| 3 | WORTH A LOOK | Did the owner do this at that time? Start with the red cards. |
| 4 | USB DEVICES, USB FILES | Does the owner know each device? Was one connected when the problem happened? |
| 5 | CAMERA AND MIC | Did the owner make a call or take a photo at that time? "Not known" only means that Windows didn't save the program's name. |
| 6 | SIGN-IN | Did someone sign in over the network, with Remote Desktop, or at a strange time? |
| 7 | CONNECTIONS, WI-FI | Is there a program, open port or network the owner doesn't know? |
| 8 | Other tabs | What else happened a few minutes before or after? |

Now write the important times in order. One event tells you little. A few events close together can show you what happened.

## Is this normal?

| What you see | Usually fine when | Check it when |
|---|---|---|
| Failed sign-ins (4625) | They come from Chrome or Edge, "at the PC" | They come over the network, or try many user names |
| New service (7045) | You know the program | The file is in a Temp or Downloads folder, or has a random name |
| Protection turned off (5001) | Someone installed another antivirus | Nobody did it, or a risky program ran at the same time |
| Log cleared (1102, 104) | The owner did it | Nobody knows why |
| New user account (4720) | A new person uses the PC | Nobody made it, or it became an administrator (4732) |
| PC didn't shut down properly (41) | The power went out, or someone held the power button | It happens often |
| Many red ERROR events | Every Windows PC has them | They started when the problem started |

## Be careful with your words

Only say what the report really shows.

| Don't say | Say this |
|---|---|
| "Your PC is clean." | "I didn't find signs of an attack in the logs I could read." |
| "He copied this file." | "Someone opened this file from this USB drive at this time. I can't see if it was copied." |
| "She did it." | "It happened in her account. Someone else may have used it." |
| "You were hacked." | "This is unusual. Here is what we should check next." |

## How to explain it

Five short points are enough:

1. **What you checked:** "I read the Windows logs from ... to ..."
2. **What you found:** one to three important things, with the time.
3. **What it means,** in simple words, and how sure you are.
4. **What you couldn't see:** missing logs and settings that were off.
5. **What to do now:** for example a full scan, new passwords or better settings.

Here is an example. The facts are made up:

> "I read the logs from the last 30 days. On 5 March at 21:10, someone or something turned off the virus protection. Two minutes later, an unknown program started. This often happens with unsafe downloads, but it doesn't prove that you have a virus. I can't see if files were copied, because Windows wasn't recording that. Please run a full scan today. Then we can turn on the missing settings together."

## When you are done

- Give the report to the owner. Delete your copy, unless you both agreed that you keep it. **Never put it online.**
- Turn on the missing settings together. The [settings guide](../settings-guide.html) shows you how.

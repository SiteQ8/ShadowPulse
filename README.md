<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="ShadowPulse">
  </picture>
</p>
<!-- /logo -->

# ShadowPulse

One Bash script for the first look at a Linux machine after an incident. It saves what disappears first, runs 29 checks for traces of an intruder, and writes a report with a SHA-256 for every file it kept.

![The report: a machine with 12 findings, each with its evidence and what to do](docs/report.webp)

*The report of a run on a machine prepared for this page. Its name, its addresses and its files are made up.*

## Run it

It needs Bash 4 or later and root. There is nothing to install: it uses the commands of the system and leaves out what is missing.

```bash
curl -sO https://raw.githubusercontent.com/SiteQ8/ShadowPulse/main/shadowpulse.sh
chmod +x shadowpulse.sh
sudo ./shadowpulse.sh
```

A full run searches the whole disk, and that takes minutes. When time is short, save what disappears first and come back for the rest:

```bash
sudo ./shadowpulse.sh --volatile --network
```

| Option | What it does |
|---|---|
| `--volatile` `--persistence` `--malware` `--users` `--network` `--logs` `--ioc` `--timeline` | Runs only the parts you name. Without any of them, all eight run |
| `--output DIR` | Puts the case folder in another place, such as `/mnt/case-disk` |
| `--quiet` | Prints the findings and the summary only |
| `--no-report` | Leaves out `report.html` |

## What it keeps, and what it reports

| Part | What it keeps | Critical | High | Medium |
|---|---|---|---|---|
| `--volatile` | Process tree, open files, kernel modules, a summary of memory maps, mounts, the environment of the shell | | A deleted file that is still open. A password or key in the environment | A kernel module without a signature. More than 20 processes under PID 1 |
| `--persistence` | Cron and at jobs, systemd units and timers, start scripts, shell profiles, SSH keys and settings | A cron job or a shell profile that downloads, decodes or opens a connection. A library in `/etc/ld.so.preload` | Commands in `rc.local`. Root may sign in over SSH | A service file changed in the last 7 days |
| `--malware` | SUID files, hidden files, changes in the system folders, the check of installed packages | One of 18 webshell patterns in the web folders. A miner. A reverse shell | Hidden files in `/tmp` and five other folders. A SUID program in an unusual place. A system program changed in the last day | A program that every user can change |
| `--users` | Accounts, groups, sudo rules, sign ins and failed sign ins | A second account with user number 0 | An account without a password. More than 50 failed sign ins | A sudo rule that asks for no password |
| `--network` | Connections with their programs, DNS, ARP, routes, firewall rules | A connection on port 1337, 4444, 5555, 6666, 8888, 9999 or 31337 | No firewall rule that refuses anything. A network card that listens to all traffic | A DNS server you have to confirm |
| `--logs` | The last 2,000 lines of the system, sign in and web server logs, and today's audit records | A log with nothing in it | More than 100 failed passwords. More than 20 failed attempts to become root | |
| `--ioc` | Outside addresses, domains, links and hashes to search for on other machines, and risky commands from the shell histories | | A download sent straight to a shell in a command history | |
| `--timeline` | Files changed in the last 72 hours, sign ins and installed packages, in order | | | |

## The case folder

```
/var/shadowpulse/case-20261222-134258/
  evidence/                 about 60 text files, one for each thing it looked at
  chain-of-custody.sha256   the hash of each file, taken as soon as it was written
  report.html               the findings by level, each with what to do next
```

To check later that nothing changed:

```bash
cd /var/shadowpulse/case-20261222-134258
sha256sum -c chain-of-custody.sha256
```

Copy the hashes to another place on the same day. Whoever can change the evidence can change them too.

## Before you run it

- **It writes to the disk.** The case folder lands on the machine itself unless you use `--output`. If the evidence may go to court, take an image of the disk and the memory first.
- **It trusts the machine.** It uses the `ps`, `ss` and `ls` it finds there. A rootkit that lies to them lies to the script as well.
- **A finding is a question.** Developer tools leave hidden files, updates change system programs, honest PHP code can look like a webshell, and `curl` in a cron job may be your own. Read the finding before you act on its level.
- **It reads files, not the journal.** A machine that keeps its logs only in the systemd journal gives the log checks nothing to read.
- **The folder holds secrets.** Sudo rules, shell histories and the environment are in it. Only root can open it, so keep it that way when you copy it.
- **Ask first.** Use it on machines you own, or with the written permission of their owner.

What changed in each version is in [CHANGELOG.md](CHANGELOG.md). To add a check, see [CONTRIBUTING.md](CONTRIBUTING.md).

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

ShadowPulse is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When a new way of staying on a machine appears, a check for it goes into the script, and the place it uses goes into the chapter’s account of eradication. It adds:

- What to take from a Linux machine in the first hour, in the order in which it disappears (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- Chain of custody in practice: a hash taken as each file is collected, and checked later (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- The places an intruder comes back from, from cron to SSH keys, as a list for a purple team exercise (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/ShadowPulse/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;ShadowPulse ملف Bash واحد لأول فحص على جهاز لينكس بعد الحادثة، يحفظ ما يزول أولا ويبحث عن آثار المهاجم، ثم يكتب تقريرا ومعه بصمة كل ملف جمعه.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

حين تظهر حيلة جديدة للبقاء في الجهاز يضاف فحصها إلى الأداة، ثم يضاف موضعها إلى شرح الاستئصال في فصل الحوادث.

- المواضع التي يعود منها المهاجم إلى الجهاز، من المهام المجدولة إلى مفاتيح SSH (الفصل 8، أمن الأنظمة ونقاط النهاية)
- ما يجمع من جهاز لينكس في الساعة الأولى، مرتبا بسرعة زواله من الاتصالات إلى الملفات (الفصل 15، الاستجابة للحوادث والتحقيق الرقمي)
- مثال عملي على سلسلة الحيازة: بصمة تحسب لكل ملف عند جمعه ثم يتحقق منها (الفصل 15، الاستجابة للحوادث والتحقيق الرقمي)

في [صفحة عن الأداة](https://siteq8.github.io/ShadowPulse/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).

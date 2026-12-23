# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> ShadowPulse

<!-- film -->
![Ten seconds of ShadowPulse on an invented server: it saves the connections and the programs first, then examines the rest and reports twelve findings](docs/flow.gif)

The first look at a Linux machine after a break-in. What disappears first is saved first.

**[How it works](https://siteq8.github.io/ShadowPulse/)** | [بالعربية](#بالعربية)
<!-- /film -->

It is one Bash script. It runs 29 checks for traces of an intruder and writes a report, with a SHA-256 for every file it kept.

![The report: a machine with 12 findings, each with its evidence and what to do](docs/report.webp)

*The report of the run in the film. The server, its name, its addresses and its files are invented.*

## Run it

It needs Bash 4 or later and root. There is nothing to install: it uses the commands of the system and leaves out what is missing.

```bash
curl -sO https://raw.githubusercontent.com/SiteQ8/ShadowPulse/main/shadowpulse.sh
chmod +x shadowpulse.sh
sudo ./shadowpulse.sh
```

A full run searches the whole disk, and that takes minutes. When time is short, save what disappears first and come back for the rest:

```bash
sudo ./shadowpulse.sh --network --volatile
```

| Option | What it does |
|---|---|
| `--network` `--volatile` `--persistence` `--malware` `--users` `--logs` `--ioc` `--timeline` | Runs only the parts you name, always in this order. Without any of them, all eight run |
| `--output DIR` | Puts the case folder in another place, such as `/mnt/case-disk` |
| `--quiet` | Prints the findings and the summary only |
| `--no-report` | Leaves out `report.html` |

## What it keeps, and what it reports

| Part | What it keeps | Critical | High | Medium |
|---|---|---|---|---|
| `--network` | Connections with their programs, DNS, ARP, routes, firewall rules | A connection on port 1337, 4444, 5555, 6666, 8888, 9999 or 31337 | No firewall rule that refuses anything. A network card that listens to all traffic | A DNS server you have to confirm |
| `--volatile` | Process tree, open files, kernel modules, a summary of memory maps, mounts, the environment of the shell | | A deleted file that is still open. A password or key in the environment | A kernel module without a signature. More than 20 processes under PID 1 |
| `--persistence` | Cron and at jobs, systemd units and timers, start scripts, shell profiles, SSH keys and settings | A cron job or a shell profile that downloads, decodes or opens a connection. A library in `/etc/ld.so.preload` | Commands in `rc.local`. Root may sign in over SSH | A service file changed in the last 7 days |
| `--malware` | SUID files, hidden files, changes in the system folders, the check of installed packages | One of 18 webshell patterns in the web folders. A miner. A reverse shell | Hidden files in `/tmp` and five other folders. A SUID program in an unusual place. A system program changed in the last day | A program that every user can change |
| `--users` | Accounts, groups, sudo rules, sign-ins and failed sign-ins | A second account with user number 0 | An account without a password. More than 50 failed sign-ins | A sudo rule that asks for no password |
| `--logs` | The last 2,000 lines of the system, sign-in and web server logs, and today's audit records | A log with nothing in it | More than 100 failed passwords. More than 20 failed attempts to become root | |
| `--ioc` | Outside addresses, domains, links and hashes to search for on other machines, and risky commands from the shell histories | | A download sent straight to a shell in a command history | |
| `--timeline` | Files changed in the last 72 hours, sign-ins and installed packages, in order | | | |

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
- **It does not copy programs.** A running program whose file was deleted is only written down. Copy it from `/proc/<pid>/exe` before you stop it.
- **A finding is a question.** Developer tools leave hidden files, updates change system programs, honest PHP code can look like a webshell, and `curl` in a cron job may be your own. Read the finding before you act on its level.
- **It reads files, not the journal.** A machine that keeps its logs only in the systemd journal gives the log checks nothing to read.
- **The folder holds secrets.** Sudo rules, shell histories and the environment are in it. Only root can open it, so keep it that way when you copy it.
- **Ask first.** Use it on machines you own, or with the written permission of their owner.

What changed in each version is in [CHANGELOG.md](CHANGELOG.md). To add a check, see [CONTRIBUTING.md](CONTRIBUTING.md).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The incident response chapter of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), takes evidence from a Linux machine in this same order, and the file of hashes that ShadowPulse writes is its example of a chain of custody. When I learn of a new way back into a machine, I add the check here and the hiding place there.

ShadowPulse is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
أول فحص لجهاز لينكس بعد الاختراق، يحفظ أولا ما يضيع أولا.

**[شرحها](https://siteq8.github.io/ShadowPulse/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في فصل الاستجابة للحوادث من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) ما يجمع من جهاز لينكس في ساعته الأولى بهذا الترتيب نفسه، وملف البصمات الذي يكتبه ShadowPulse مثاله على سلسلة الحيازة، وكلما عرفت حيلة جديدة للعودة إلى الجهاز أضفت فحصها هنا وموضعها هناك.

&rlm;ShadowPulse من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).

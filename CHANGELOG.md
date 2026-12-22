# Changelog

## 1.0.2, 22 December 2026

Fixed

- In a full run the connections were saved fifth, after a search of the whole disk that can take minutes. They are now saved first, then the processes, then the rest.
- The list of outside addresses holds the connections that closed during the run as well.

## 1.0.1, 22 December 2026

Fixed

- The script stopped halfway when a command was missing or a search found nothing. It now runs to the end.
- A running miner was never reported.
- Failed sign-ins were counted wrongly when only one of auth.log and secure existed, so password guessing was not reported.
- The outside address of a connection was read from the wrong column.
- The default .bashrc of Debian and Ubuntu was reported as a backdoor, a locked account as an account without a password, and a commented PermitRootLogin line as an active one.
- An rsync job in cron was taken for netcat.
- Names of files found on the machine no longer reach eval, the terminal or the report as they are.

Changed

- Only root can read the case folder.
- The hashes hold paths inside the case folder, so they can be checked after it is copied.
- `--quiet` leaves only the findings and the summary.
- The report is light, plain and fit to print.

## 1.0.0, 9 March 2026

- Eight parts: volatile data, persistence, malware, accounts, network, logs, indicators and timeline.
- A SHA-256 for every evidence file and an HTML report.

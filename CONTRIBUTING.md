# Contributing

To add a check:

1. Put it in the part of `shadowpulse.sh` it belongs to.
2. Keep the evidence first, with `save_evidence` for the output of a command, `save_text` for text and `save_files` for a list of files. Each of them hashes what it writes.
3. Report with `add_finding`, a level, a short title, what was seen and what to do.
4. Try it on Debian or Ubuntu and on a system of the Red Hat family, once where it should fire and once where it should not.

Three rules:

- Bash 4 and the usual commands of the system, nothing to install.
- Read only. The script changes nothing outside its case folder.
- Names of files on the machine are data. Never pass them to `eval`.

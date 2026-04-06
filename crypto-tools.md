## Offline cracking (you have the hash):
- Hashcat — your 4070 Ti is a beast here. Feed it your wordlist, add rule files (best64.rule, OneRuleToRuleThemAll), and it'll multiply your 100k list into tens of millions of intelligent guesses. This is your primary weapon.
- John the Ripper — similar but better for some formats (zip files, KeePass, Office docs, SSH keys). Good rule engine too.

## Online cracking (you're hitting a live login):
- Hydra — brute-forces live services (SSH, FTP, HTTP forms, RDP). Rate-limited by the target though, so your 100k list might take hours/days depending on lockout policies.
- Burp Suite — for web login forms specifically, handles CSRF tokens and session management that Hydra can't.

## Wordlist enrichment:
- CeWL — scrapes a target's website to build custom wordlists (company names, product names, staff names)
- Combine that with your generic 100k list and hashcat rules
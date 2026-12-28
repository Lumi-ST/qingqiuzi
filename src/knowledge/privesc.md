# Privilege Escalation — from foothold to root

Trigger: you hold a shell or user on the target but `id` shows uid != 0, and
the next flag (or the next hop) lives behind root. In multi-stage challenges
the later flags are almost always root flags.

## Yield order — cheapest first, stop when root lands
1. **Localhost root services** — `ss -tlnp`: anything bound to 127.0.0.1 was
   invisible to your external scans but is reachable from the box itself.
   curl/mysql/redis-cli/nc it. Unauth DBs, admin panels, debug endpoints and
   old daemons (CUPS, vsftpd, ancient sudo/cupsd) are classic题眼.
2. **sudo rules** — `sudo -l`: NOPASSWD entries first. Whatever sudo may run,
   pull its GTFOBins recipe: `kb_lookup("<binary>")` or read
   `/opt/agent/kb/gtfobins/<binary>` directly.
3. **SUID/SGID** — `find / -perm -4000 -o -perm -2000 -type f 2>/dev/null`.
   Frequently exploitable: bash (`-p`), find, vi/vim, cp, mv, env, python3,
   awk, nmap, tcpdump...
4. **Writable config / cron** — root cron scripts writable by you;
   `/etc/passwd` writable → append a root hash you control; writable PATH dirs
   used by root services; writable systemd units; `/etc/sudoers.d/`;
   `.bash_history`/`.env` of root leaking the next credential.
5. **Capabilities** — `getcap -r / 2>/dev/null`: cap_dac_read_search → read
   anything; cap_setuid/setgid → self-root; cap_dac_override → bypass checks.
6. **Groups** — docker group → `docker run -v /:/host alpine chroot /host sh`
   (or mount + chroot); lxd/adm/shadow groups; shadow → offline crack of
   /etc/shadow with the wordlists.
7. **Kernel / services** — last resort: `uname -a` against known exps; prefer
   the stable route over a compile-and-pray kernel exploit.

## One-shot enumeration (paste, read, then pick the vector)
```bash
id; sudo -l 2>/dev/null; uname -a; head -2 /etc/os-release
ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null
find / -perm -4000 -type f 2>/dev/null; find / -perm -2000 -type f 2>/dev/null
getcap -r / 2>/dev/null; ls -la /etc/cron* /var/spool/cron 2>/dev/null
ls -ld /etc/passwd; grep -v ':x:' /etc/passwd | head; systemctl list-units --type=service 2>/dev/null | head
```

## Windows targets
- `whoami /all` + `systeminfo` (patch level?), then: writable service binaries
  or unquoted service paths → restart-as-SYSTEM; `schtasks` writable tasks;
  `AlwaysInstallElevated` registry; SeImpersonate/SeAssignPrimaryToken
  (potato-style); saved credentials; `net localgroup administrators`.
- `kb_lookup("windows privesc")` for the skill-pack version.

## Proof & hand-off
- Proof is `sudo -n id` → uid=0, or the root flag itself — record the vector in
  TRIED with its one-line result (usable / not / n-a; test ALL applicable
  vectors, don't stop at the first success or first failure).
- After root: sweep `/root`, `/root/.ssh/`, `/etc/shadow`, other homes, and the
  config dirs — the next hop's credentials usually live there. Feed them to
  the vault; then move to the next challenge.

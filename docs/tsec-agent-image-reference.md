# tsec-agent:latest — in-image probe reference

Every fact below was verified **inside the image** on `cxjsteven@172.21.1.170`, not read from docs.
Reproduce with the established pattern:

```bash
KEY=C:\Users\chenx13\.ssh\id_ed25519_tsec
# write a LF-only probe script locally, then:
scp -i $KEY -o BatchMode=yes .probeN.sh cxjsteven@172.21.1.170:/tmp/probeN.sh
ssh -i $KEY -o BatchMode=yes cxjsteven@172.21.1.170 "tr -d '\r' < /tmp/probeN.sh | bash"
# inside, each tool is run as:
docker run --rm --entrypoint bash tsec-agent:latest -c '...'
```

Container caveats that shaped the probes: **no `bc`, no `xxd`, no `time`** (time with
`date +%s%N` + `$(( ))`, hex-dump with `od -An -tx1`); avoid single quotes inside the
`docker -c '...'` wrapper (quote clash).

Version snapshot: Python 3.11.2 · ffuf 1.1.0 · nuclei 3.11.1 · sqlmap 1.7.2 · nmap 7.93 ·
hashcat 6.2.6 (PoCL 3.1) · john 1.9.0-2 (Debian, non-jumbo).

---

## G. General / environment  *(read this first)*

- Runs as **root (uid=0)**. Box: **8 CPU / 15.4 GB RAM**.
- `env` is nearly empty — `TERM` and `HOME` unset (HOME resolves to `/root`), `USER`/`SHELL` empty.
  **Export `TERM=xterm`** (or `dumb`) to silence pwntools/terminfo warnings.
- DNS + egress work (`curl` → 200; `/etc/resolv.conf` nameserver `172.21.0.1`).
- `PATH` puts **`/opt/venv/bin` first**, so `python`, `ffuf`, etc. resolve there.
- `ENTRYPOINT = /opt/agent/entrypoint.sh` (waits for VPN → platform → driver). Extra `CMD` args are
  handed to the driver; a bare `bash -c` overrides the entrypoint (what the probes used).
- `/opt/agent/` contains: `entrypoint.sh`, `kb/`, `nuclei-templates/`, `src/`, `tools/`, `wordlists/`.
- **ToolExecutor API** (`/opt/agent/src/tools.py`, class `ToolExecutor`) — the deterministic attack surface:
  - `shell(command="", timeout=…, background=False, session="") -> str` (timeout clamped to
    `SHELL_DEFAULT_TIMEOUT`..`SHELL_MAX_TIMEOUT`)
  - `http(method="GET", url="", headers=None, body="", timeout=20, follow_redirects=True, session="") -> str`
  - `cve_match(text, limit=5) -> str` — fingerprint→CVE direct-hit layer, zero LLM
  - `crypto_probe(data, keys=None, crib="", limit=8) -> str` — deterministic decrypt pipeline
  - plus `tcp` / `read_file` / `write_file` / `list_dir` / `kb_lookup` / `report_flag`.

**GOTCHA:** minimal shell (no `bc`/`xxd`/`time`); empty `env` (set `TERM`); `/opt/venv/bin` shadows system tools.

---

## A. Python venv

- `/opt/venv/bin/python` = **Python 3.11.2**, prefix `/opt/venv`.
- **Import OK:** `z3` 5.5.0, `pwn` (pwntools), `impacket`, `requests` 2.34.2, `Cryptodome` 3.24.2,
  `yaml` 6.0.5, `paramiko` 5.1.0, plus stdlib `sqlite3` / `hashlib` / `binascii`.
  `telnetlib` imports but is **deprecated**.
- **MISSING: `z3calc`, `Crypto`, `jwt`, `pexpect`.**
- Alias trap: **Cryptodome is installed but the `Crypto` package is NOT** → always
  `from Cryptodome.Cipher import DES`, never `from Crypto…`.
- `import z3; z3.Solver()` works as a one-liner (returns sat). The **`z3.solver` submodule is missing** —
  use `import z3` + `z3.<…>`, not `z3.solver.<…>`.

**GOTCHA:** no `Crypto`/`jwt`/`pexpect`/`z3calc`; `telnetlib` deprecated; `import z3` (not `z3.solver`).

---

## B. ffuf 1.1.0

- Verified flags: `-w` (wordlist), `-u` (URL with `FUZZ`), `-mc`/`-fc` (match/filter status codes),
  `-p` (delay — **there is no `-rate`**), `-t` (threads, default 40), `-timeout` (default 10),
  `-s` (silent), `-o` + `-of json|csv|…` (default json), `-recursion`/`-recursion-depth`, `-maxtime`,
  `-ac` (auto-calibration), `-e` (extensions), `-D` (debug), `-mode`.
- Worked command + **real output**:

```bash
ffuf -w /usr/share/wordlists/dirb_common.txt -u "http://127.0.0.1:8099/FUZZ.txt" -mc 200 -of csv -o /tmp/f.csv -s
```

```text
$ cat /tmp/f.csv
FUZZ,url,redirectlocation,position,status_code,content_length,content_words,content_lines,resultfile
admin,http://127.0.0.1:8099/admin.txt,,286,200,6,1,2,
```

- `-of csv -o file` writes the file **and** still prints the table to stdout; `-s` reduces stdout to just
  the matched values (`admin`).
- Wordlists present: `/usr/share/wordlists/dirb_{common,small,big}.txt` plus many `dirb_vuln_*.txt`.
  **`dirb_common.txt` = 4614 lines.**

**GOTCHA:** **exit code is 0 whether or not anything matched** — judge by output, not rc. No `-rate`;
throttle with `-p` + `-t`. csv requires `-o`.

---

## C. nuclei 3.11.1

- Verified flags: `-j`/`-jsonl` (**`-json` is undefined**), `-duc` (skip update check → offline),
  `-mt` (max run time, caps the scan), `-tl`/`-tgl` (list templates/tags; **no `-ld`**), `-severity`,
  `-nc`, `-silent`, `-stats -si`, `-o`.
- Templates: default dir **`/root/nuclei-templates` is a symlink → `/opt/agent/nuclei-templates`**
  (one source of truth). **14923 yaml total**; `http`=12464 dominates, then cloud=671, file=448,
  network=333, code=306, dast=252, workflows=207, javascript=143, ssl=41, dns=31, headless=26,
  websocket=1. **No top-level `cves`** (CVE templates are tagged/nested, not a top dir).
- Worked command + **real hit line**:

```bash
nuclei -u http://127.0.0.1:8099 -duc -j        # JSON findings, offline
```

```text
[test-hit] [http] [info] http://127.0.0.1:8099/
```

- `-j` emits one full JSON object per finding.
- A **custom template requires an `info.author` field** or nuclei throws an FTL parse error.
- Timing budget: full `http/` critical set ≈ **148 s uncapped**; `-mt 10s` caps a run to ~10 s.
  A focused (~550-template) CVE run ≈ 26 s.
- stderr "nuclei-ignore ERR" lines are harmless noise.

**GOTCHA:** **rc = 0 for hit and miss alike** — parse stdout. Use `-j` (not `-json`), `-duc` for offline,
`-mt` to bound time. Custom templates need `info.author`.

---

## D. sqlmap 1.7.2  (`/usr/bin/sqlmap`)

- `--batch` auto-answers every prompt (no hang; e.g. *"Do you want to reduce requests? [Y/n] Y"*).
- Worked fail-fast command (**real**, ~4.9 s, ends `[*] ending`):

```bash
sqlmap -u "http://127.0.0.1:8099/?id=1" --dbs --level=1 --risk=1 --batch --timeout=5 --retries=1 </dev/null
```

- Verified flags: `-u` / `--data` / `--cookie` / `--dbms` / `--level` / `--risk` / `--batch` /
  `--threads` (def 1) / `--technique` (def BEUSTQ) / `--dbs` / `--tables` / `--columns` / `--dump` /
  `--current-user` / `--current-db` / `--is-dba` / `--passwords` / `--string` / `--proxy` /
  `--random-agent` / `--prefix` / `--suffix` / `--smart` / `--timeout` (def 30) / `--retries` (def 3) /
  `-o` (all optimizations) / `--forms` / `-F` / `-b` / `--banner` / `--os-shell` / `--non-interactive` / `--eval`.
- **`--crack` requires exactly 1 argument; `--strength` does NOT exist.**
- Output dir: **`/root/.local/share/sqlmap/output/`** (not `~/.sqlmap`); HOME=/root is writable;
  `--output-dir` optional.

**GOTCHA:** `--batch` = no hang (~5 s fail-fast). Results land in `~/.local/share/sqlmap`. `--crack` needs
an arg. No `--strength`.

---

## E. nmap 7.93

- Runs as root (all scan types available).
- Worked command + **real grepable output**:

```bash
nmap -Pn -p 22,80,443,8099 -sV -oG - 127.0.0.1
```

```text
# Nmap 7.93 scan initiated ... as: nmap -Pn -p 22,80,443,8099 -sV -oG - 127.0.0.1
Host: 127.0.0.1 (localhost)	Status: Up
Host: 127.0.0.1 (localhost)	Ports: 22/closed/tcp//ssh///, 80/closed/tcp//http///, 443/closed/tcp//https///, 8099/open/tcp//http//SimpleHTTPServer 0.6 (Python 3.11.2)/
# Nmap done ... scanned in 6.44 seconds
```

- `-oG` = grepable: `Host: <ip> (<name>)\tStatus:` then `Ports: <port>/<state>/<proto>//<name>//<version>/`.
- Verified flags (via `-h`): `-sV` / `-sC` / `-Pn` / `--top-ports` / `-p` / `-oN` / `-oG` / `-oX` / `-oA` /
  `--script` / `-T4` / `--min-rate` / `--open` / `--version-light`.
- Timing: `nmap -sV -Pn --top-ports 100 127.0.0.1` ≈ **0.44 s**; the extra seconds come from `-sV`
  version-probing an open port (the 8099 sample above took ~6 s), not from the port sweep.

**GOTCHA:** `-oG` is the machine-readable format (tab-separated `Status`/`Ports` lines). `-sV`, not the
port count, is what adds runtime.

---

## F. hashcat 6.2.6 + john 1.9.0

### hashcat — CPU-only via PoCL 3.1 (Xeon E5-2630 v4, 8 MCU devices) → **always pass `--force`**

Cracks verified (mode → recovered):

| hash | mode | note |
|---|---|---|
| MD5 | **0** | ✓ |
| SHA1 | **100** | ✓ |
| NTLM | **1000** | `8846f7eaee8fb117ad06bdd830b7586c` ✓ |
| SHA256 | **1400** | ✓ |
| SHA512 | **1700** | 1800 → "Separator unmatched" |
| bcrypt | **3200** | `$2b$04$…` ✓ |
| LM | **3000** | verified via example crack (below) |

- **LM = mode 3000, verified** by cracking hashcat's own example: `299bd128c1101fd6` → `HASHCAT`
  (Recovered 1/1). The LM digest here is a single 8-byte (16-hex) block; `Password.Len.Max = 7`;
  hashcat splits a 32-hex input into two halves.
- Timing: **cold run ~25 s** (PoCL device init; one 42 s outlier), **warm 299 ms** for a 10k-wordlist MD5.
- `hashcat --identify` exists; `--example-hashes` is an alias of `--hash-info`. Wordlists are CRLF;
  hashcat strips `\r`.

```bash
hashcat -m 3000 --force -o out.txt hash.txt wordlist.txt      # LM
hashcat -m 0   --force hash.txt wordlist.txt                  # MD5
```

### john — Debian **john 1.9.0-2, NOT jumbo**

- `--list=formats` / `subformats` / `rules` / `charsets` all return "Unknown option".
- Confirmed working: `--format=md5crypt`, `--format=descrypt`.
- Auto-detect on a bare 32-hex digest picks **LM** → 0 cracked. Pot at `/root/.john/john.pot` (+ `john.log`).
  ~100 ms per 10k run.
- **`hashid`: MISSING** (no binary, no python module).

**GOTCHA:** **`--force` required** (CPU/PoCL). Cold ~25 s vs warm ~0.3 s. SHA512 = **1700** (not 1800).
**john is non-jumbo**: no `raw-md5`, auto-detect → LM — **use hashcat for bare digests**.

### LM deep-dive (the one thing that didn't behave)

- Empty LM half = **zero key** → `AAD3B435B51404EE` (7-spaces → `521BDD3081486ED7`, 8-spaces → `C933420B63573791`).
- Hand-computed halves for "123456": null-pad → `A434A726C24F0BD4`, space-pad → `78387FF3A823AA0A`.
  **Neither matched hashcat** (a supplied pair recovered 0/4), confirming hashcat uses its own LM key
  derivation. Five PyCryptodome DES layouts (raw / `<<1` / odd-parity / reversed / bit-reversed) all failed
  to reproduce `299bd128c1101fd6`.
- **Verdict: LM = mode 3000, verified working** via the example crack. Treat `hashcat --example-hashes`
  as the ground truth for LM rather than re-deriving the hash by hand.

---

## Cross-tool "rc is useless" summary

Three tools return **exit code 0 even when nothing is found** — always parse stdout, never rc:
**ffuf**, **nuclei**, and (fail-fast) **sqlmap**. This is the single most common scripting trap in this image.
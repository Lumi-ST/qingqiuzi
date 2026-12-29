# tsec-agent:latest — Security Tool CLI Reference (probed 2026-12-29)

Image facts: `tsec-agent:latest` = `qingqiuzi:latest` (same image id). `qingqiuzi-pentest:latest` has identical tool versions. Container runs as **root** (uid=0). `python3` on PATH = `/opt/venv/bin/python3` (3.11.2, prefix `/opt/venv`). DNS works inside the container (github.com resolves).

Wordlists: `/opt/agent/wordlists/{dirb_common.txt (4614 lines), dirb_small.txt (959), dirb_big.txt, passwords.txt, passwords_top10k.txt (CRLF line endings!), paths.txt}`. Nuclei templates: `/opt/agent/nuclei-templates` (14923 yaml). NOTE: `/root/nuclei-templates` also exists but is an EMPTY skeleton (0 yaml) — nuclei's default discovery finds nothing there.

---

## 1. ffuf 1.1.0 — `/usr/bin/ffuf`

Exact flags (from `ffuf -h`):
- Target/input: `-u 'http://host/FUZZ'`, `-w /path/wordlist.txt` (also `-w file:KEYWORD`, multiple -w with `-mode clusterbomb|pitchfork`), `-e ext1,ext2`, `-D` (dirsearch mode), `-X method`, `-H 'Name: Value'`, `-b cookie`, `-d POSTdata`, `-r` follow redirects, `-x proxy`, `-ic` ignore comments.
- Status: `-mc 200,301,302` (match; default `200,204,301,302,307,401,403`), `-fc` (filter).
- Content matchers: `-ml` lines, `-mw` words, `-ms` size, `-mr` regexp; filters `-fl/-fw/-fs/-fr`.
- Recursion: `-recursion` (URL must end in FUZZ), `-recursion-depth N`.
- Rate/time: `-t` threads (default 40), `-p 0.1` or `-p 0.1-2.0` delay — **there is NO `-rate` flag**; `-timeout 10` per-request; `-maxtime`/`-maxtime-job` total caps.
- Output: `-o file`, `-of json|ejson|html|md|csv|ecsv|all` (default json), `-s` silent, `-c` color, `-v` verbose, `-ac` auto-calibrate.

CRITICAL behaviors (all verified by running):
- **`-of csv` needs `-o` to take effect.** Without `-o`, stdout is the human-readable table (banner + progress + `word [Status: 301, Size: 0, Words: 1, Lines: 1]` lines) regardless of `-of`. JSON also only goes to the file (stdout is never JSON).
- `-s` prints ONLY matched words, one per line (most compact).

Worked command (real scan of `python3 -m http.server 8099 --directory /usr/share/doc &`; 4614 words, `-t 50`, ~2300 req/s, finished in ~2-3 s):
```
ffuf -w /opt/agent/wordlists/dirb_common.txt -u http://127.0.0.1:8099/FUZZ -mc 200,301,302 -t 50 -of csv -o /tmp/out.csv -s
```
Real `/tmp/out.csv` (15 lines):
```
FUZZ,url,redirectlocation,position,status_code,content_length,content_words,content_lines,resultfile
,http://127.0.0.1:8099/,,1,200,23431,486,491,
bash,http://127.0.0.1:8099/bash,/bash/,591,301,0,1,1,
```
Compact `path status size` listing: `cut -d, -f1,5,6 /tmp/out.csv` (or parse the non-silent text lines).

---

## 2. gobuster 3.5 — `/usr/bin/gobuster`

`gobuster dir` flags (verified from `gobuster dir -h`): `-u`, `-w`, `-s "200,300-400,404"` status whitelist (ranges OK), `-b` blacklist (**default "404"**), `-t` threads (default 10), `--timeout 5s` (Go duration), `-x txt,php` extensions, `--exclude-length N` (ints, repeatable), `-q`, `-o file`, `-e` expanded URLs, `--no-progress`, `--delay 1500ms`, `--random-agent`, `-k`, `--retry`/`--retry-attempts`, `-m`, `-H`, `-n`, `--hide-length`.

CRITICAL gotcha: **`-s` conflicts with the default `-b 404`** → `Error: error on parsing arguments: status-codes ("200,301,302") and status-codes-blacklist ("404") are both set`. Fix: pass **`-b ""`** together with `-s` (or use only `-b`).

Worked command:
```
gobuster dir -u http://127.0.0.1:8099 -w /opt/agent/wordlists/dirb_common.txt -t 50 --timeout 5s -b "" -s "200,301,302" -q -o /tmp/gob.txt
```
Real output line format:
```
/bash                 (Status: 301) [Size: 0] [--> /bash/]
```
`--exclude-length 23431` verified working (drops the directory-listing page).

---

## 3. nuclei 3.11.1 — `/usr/local/bin/nuclei`

CRITICAL answers (all from full `-h` + real runs):
- **Total-time cap: `-mt, -max-time`** (e.g. `-mt 60s`). NO `-budget`, NO `-mho` in 3.11.1.
- **Update check: `-duc, -disable-update-check`.** Without it, first run does a network template-update check (~32 s wall when `~/nuclei-templates` is empty). With `-duc`: instant.
- **Template auto-discovery FAILS here**: default dir `/root/nuclei-templates` exists but has 0 yaml → `[FTL] Could not run nuclei: no templates provided for scan`. **Always pass `-t /opt/agent/nuclei-templates`** (or a subdir/file). Note `-ut` = *update* templates (git), NOT a dir selector; `-ud` = custom update dir.
- No `-json` flag: use `-j`/`-jsonl` (JSONL on stdout) or `-je`/`-json-export` (file). No `-state`.
- Other useful: `-u`/`-l`, `-s`/`-es` severity, `-tags`/`-etags`/`-itags`, `-id`/`-eid`, `-a` author, `-pt` protocol type, `-rl` rate-limit (default 150/s), `-c` concurrency (default 25), `-timeout` (per-request, default 10), `-retries`, `-mhe`/`-nmhe`, `-silent`, `-nc`, `-or` (omit raw req/resp from JSON), `-me` markdown-export, `-se` sarif-export, `-stats`/`-si`, `-debug`/`-dreq`/`-dresp`, `-tl` list templates, `-tv` templates version, `-hc` health-check, `-ni` no-interactsh, `-resume`, `-stream`.

Timing vs local http.server (verified):
- FULL template set: loads **12069 templates / 167605 requests**, ~210 req/s → only **8% in 80 s**. Too slow for a 60-90 s budget unless capped with `-mt`.
- `-t .../http/cves/2021 -severity critical,high`: **19 s**, exit 0.
- Single template file: **<1 s**.
- Recommendation: scope to a subdirectory (http/cves, http/misconfiguration, http/exposed-panels) and/or `-s`/`-tags`, plus `-mt 60s` as a hard cap.

Output formats (real):
- Default text finding line:
  `[http-missing-security-headers:strict-transport-security] [http] [info] http://127.0.0.1:8099`
- JSONL (`-j -or`, one line per finding; keys):
  `{"template":..., "template-id":"http-missing-security-headers", "info":{"name":"HTTP Missing Security Headers","author":[...],"tags":[...],"severity":"info",...}, "matcher-name":"x-frame-options", "type":"http", "host":"127.0.0.1", "port":"8099", "scheme":"http", "url":"http://127.0.0.1:8099", "matched-at":"...", "request":"...", "response":"...", "matcher-status":true, "curl-command":"...", "timestamp":"..."}`
- Banner is printed unless `-silent`.

Worked command:
```
nuclei -u http://127.0.0.1:8099 -t /opt/agent/nuclei-templates/http/misconfiguration -mt 60s -duc -silent -nc -j -or -o /tmp/nuclei.jsonl
```

---

## 4. sqlmap 1.7.2 — `/usr/bin/sqlmap` (Debian 1.7.2-1 → /usr/share/sqlmap/sqlmap.py)

Verified flags (basic `-h` + advanced `-hh`):
`-u/--url`, `--data`, `--cookie`, `--random-agent`, `--proxy`, `--headers`, `--tor`, `--delay`, `--timeout` (default 30), `--retries` (default 3), `--time-sec` (default 5), `--safe-url`, `--safe-freq`, `--predict-output`, `--threads` (default 1), `--prefix`, `--suffix`, `--tamper`, `--string`, `--not-string`, `--regexp`, `--smart` (**advanced help only**: "Perform thorough tests only if positive heuristic(s)"), `--text-only`, `--titles`, `--technique` (default "BEUSTQ"), `--union-cols`, `--union-char`, `--union-from`, `-b/--banner`, `--is-dba`, `--users`, `--comments`, `--sql-query`, `--sql-shell`, `--udf-inject`, `--os-cmd`, `--os-shell`, `--os-pwn`, `--priv-esc`, `--msf-path`, `--check-internet`, `--csv-del`, `--dump-format`, `--eta`, `--flush-session`, `--forms`, `--hex`, `--output-dir`, `--dbs`, `--tables`, `--columns`, `--schema`, `--dump`, `--dump-all`, `--current-user`, `--current-db`, `--passwords`, `--batch`, `--level` (1-5), `--risk` (1-3), `--skip-waf`, `--scope`, `--second-url`, `--second-req`, `--wizard`, `--exclude-sysdbs`, `-X EXCLUDE`, `--mobile`, `--host`, `--code`, `--drop-set-cookie`, `--csrf-retries`, `-z MNEMONICS` (e.g. `"flu,bat,ban,tec=EU"`), `--list-tamps` (exists), `--dbms`.

NOT present in this build (verified against the source file): `--crack`, `--identify-waf`, `--exclude-search`.

CRITICAL behaviors (verified):
- `--batch` = "Never ask for user input, use the default behavior". With `--batch` it auto-answered the UNION-reduction prompt with `Y`. Without `--batch` and stdin=/dev/null it did NOT hang in this test (5 s, no prompt reached) — but always pass `--batch` in the wrapper to be safe (TTY prompts exist, e.g. os-shell).
- Data dir: `/root/.local/share/sqlmap` (XDG layout, created on first run; writable as root). `--output-dir DIR` overrides (writes `results-*.csv` there).
- Every run prints `[WARNING] your sqlmap version is outdated` (network check; harmless).
- No-SQLi target → exits cleanly in **~5 s** at `--level=1 --risk=1` with `[ERROR] all tested parameters do not appear to be injectable...` + a results CSV. Fail-fast knobs: low `--level`/`--risk`, `--timeout`, `--retries`, `--time-sec`, `--technique`, `--flush-session` (clears stale session).

Worked command:
```
time sqlmap -u "http://127.0.0.1:8099/?id=1" --batch --dbs --level=1 --risk=1 --flush-session --output-dir=/tmp/sqlmapout
```
Real tail:
```
[08:16:45] [WARNING] GET parameter 'id' does not seem to be injectable
[08:16:45] [ERROR] all tested parameters do not appear to be injectable. Try to increase values for '--level'/'--risk' options...
[08:16:45] [INFO] you can find results of scanning in multiple targets mode inside the CSV file '/tmp/sqlmapout/results-12292026_0816am.csv'
[*] ending @ 08:16:45 /2026-12-29/
elapsed=5s
```

---

## 5. nmap 7.93 — `/usr/bin/nmap`

Verified flags: `-sV`, `-sC` (= `--script=default`), `-Pn`, `--top-ports N`, `-p`, `--open`, `--min-rate N`, `-oN/-oX/-oS/-oG file`, `--script=...`, `--version-intensity 0-9`, `-T<0-5>` ("Set timing template"). Container is **root**, so -sV/-sC/raw sockets need no sudo.

Timing on localhost (verified): plain `nmap -Pn -p 22,80,443,8099 --open` → **0.06 s**; `-sV` single port → **6.44 s** (probes dominate); `-sC -p 8099` → 0.39 s; `--top-ports 20 -sV` → 0.41 s.

Worked example + real `-oG` output:
```
nmap -Pn -p 8099 -oG /tmp/grep.grep 127.0.0.1
```
```
# Nmap 7.93 scan initiated Tue Dec 29 08:18:41 2026 as: nmap -Pn -p 8099 -oG /tmp/grep.grep 127.0.0.1
Host: 127.0.0.1 (localhost)	Status: Up
Host: 127.0.0.1 (localhost)	Ports: 8099/open/tcp//unknown///
```
-sV real line: `8099/tcp open  http    SimpleHTTPServer 0.6 (Python 3.11.2)`.

---

## 6. hashcat 6.2.6 + john 1.9.0

### hashcat — WORKS CPU-ONLY (important!)
- OpenCL via **PoCL** (pocl-opencl-icd installed): `Device #1: pthread-haswell-Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz, ... 8MCU`. No "No devices found" error. **`--force` NOT required** (ran fine without; harmless to include).
- Speed: ~142 kH/s for MD5 on 8 cores → passwords_top10k.txt cracks in <1 s.
- Modes VERIFIED from `hashcat --help`: **0=MD5, 100=SHA1, 1400=SHA2-256, 1700=SHA2-512, 1000=NTLM, 3000=LM, 500=md5crypt ($1$), 1500=descrypt/DES (Unix), 3200=bcrypt $2*$, 1800=sha512crypt $6$, 7400=sha256crypt $5$, 1600=Apache $apr1$, 10=md5($pass.$salt), 20=md5($salt.$pass), 1100=DCC/mscache, 12000=PBKDF2-HMAC-SHA1, 10900=PBKDF2-HMAC-SHA256, 200=MySQL323, 300=MySQL4.1/5, 11200=MySQL CRAM (SHA1), 5100=Half MD5, 101=nsldap SHA-1(Base64), 6000=RIPEMD-160**.
- Real crack verified: `hashcat -m 0 -a 0 /tmp/md5b.txt /opt/agent/wordlists/passwords_top10k.txt -O` recovered `d8578edf8458ce06fbc5bb76a58c5ca4:qwerty`; `hashcat -m 0 /tmp/md5b.txt --show` prints it.
- Note: passwords_top10k.txt has CRLF endings; hashcat still matched words fine.

### john — CLASSIC 1.9.0 (NOT jumbo!)
- Formats ONLY: `descrypt/bsdicrypt/md5crypt/bcrypt/LM/AFS/tripcode/dummy/crypt`. **No raw MD5/SHA1/SHA256**, no `dynamic=...`, `--list=formats` → "Unknown option".
- Auto-detect pitfall: a 32-hex MD5 is misdetected as LM → 0 cracked.
- Verified working: `john --format=md5crypt --wordlist=/opt/agent/wordlists/passwords_top10k.txt /tmp/jhc.txt` → "1 password hash cracked, 0 left".
- Pot file: `/root/.john/john.pot` (created on first run). `john --show <file>` lists cracked.
- Wrapper rule: **raw MD5/SHA/NTLM/LM → hashcat; crypt-style ($1$, $2a$, traditional DES, LM, AFS, tripcode) → john.**

### hashid — MISSING (no python module, no binary)
Wrapper must guess type from LENGTH + charset:
- 32 hex → MD5 (`-m 0`), fallback NTLM (`-m 1000`)
- 40 hex → SHA1 (`100`)
- 64 hex → SHA256 (`1400`)
- 128 hex → SHA512 (`1700`)
- 13 chars of `./0-9A-Za-z` → DES crypt (`1500`)
- `$1$...` → md5crypt (`500`); `$2a$/$2x$/$2y$...` (60 ch) → bcrypt (`3200`); `$5$...` → sha256crypt (`7400`); `$6$...` → sha512crypt (`1800`); `$apr1$...` → (`1600`)

---

## 7. /opt/venv/bin/python

- `which python3` → `/opt/venv/bin/python3`; `python3 -V` → Python 3.11.2; `sys.prefix` → `/opt/venv`. Canonical path `/opt/venv/bin/python` exists; `python`/`python3.11` also on PATH. **No `py` launcher.**
- Imports verified: **z3 ✓, pwn ✓, impacket ✓, requests 2.34.2 ✓, Cryptodome 3.24.2 ✓, paramiko 5.1.0 ✓, yaml 6.0.5 ✓**. `hashid` ✗ ModuleNotFoundError.
- z3: there is no `z3.solver` submodule path — use `import z3; z3.Solver()` (verified: `s.add(x>3); s.check()` → `sat [x = 4]`) or `from z3 import *`.
- pwntools: `from pwn import *` prints `Warning: _curses.error: setupterm: could not find terminfo database / Terminal features will not be available...` when TERM is unset. **Silenced by setting `TERM=xterm`** (or `TERM=dumb`, also verified). Wrapper should set `TERM=xterm` in the subprocess env.

---

## Quick copy-paste cheat sheet
```bash
# ffuf (dir enum, compact csv)
ffuf -w /opt/agent/wordlists/dirb_common.txt -u http://TARGET/FUZZ -mc 200,301,302 -t 50 -of csv -o /tmp/out.csv -s

# gobuster (NOTE -b "" with -s)
gobuster dir -u http://TARGET -w /opt/agent/wordlists/dirb_common.txt -t 50 --timeout 5s -b "" -s "200,301,302" -q -o /tmp/gob.txt

# nuclei (scoped + time cap + offline-safe)
nuclei -u http://TARGET -t /opt/agent/nuclei-templates/http/cves -mt 60s -duc -silent -nc -j -or -o /tmp/nuclei.jsonl

# sqlmap (fast probe)
sqlmap -u "http://TARGET/?id=1" --batch --dbs --level=1 --risk=1 --flush-session --output-dir=/tmp/sqlmapout --timeout 10 --retries 1

# nmap
nmap -Pn -sV -sC --top-ports 100 -T4 -oG /tmp/scan.gnmap TARGET

# hashcat (CPU)
hashcat -m 0 -a 0 /tmp/hash.txt /opt/agent/wordlists/passwords_top10k.txt -O && hashcat -m 0 /tmp/hash.txt --show

# john (crypt formats only)
john --format=md5crypt --wordlist=/opt/agent/wordlists/passwords_top10k.txt /tmp/hash.txt
```
# pwn — memory corruption & binary exploitation

> Routed when the challenge signals pwn / overflow / rop / heap / format /
> shellcode / bof. pwntools is in the image (`from pwn import *`); binutils
> (objdump / readelf / nm / strings) cover static triage. **r2/rizin are NOT
> installed** — disassemble with `objdump -d -M intel`.

## Triage first — never blind-overflow
- `file` + `readelf -h` + `objdump -f`: bit width, NX, PIE, RELRO, canary,
  FORTIFY. `strings -a` for hints ("cat flag", backdoor functions, prompts).
- 32 vs 64 bit decides gadget width: `p32` vs `p64`, and 64-bit addresses
  often carry a null byte that truncates `read()`-based payloads.
- Find the crash offset with a cycle pattern before building anything:
  `python3 -c 'print(cyclic(300, n=8))' | ./prog`, read the faulting RIP,
  then `cyclic -l <rip>` (or `pattern offset` in pwntools).

## Stack overflow → ret2win / ROP
- **ret2win**: overwrite the saved RIP with the win-function address. Place
  the address so no `\x00` lands mid-flag when the overflow is read-string
  based; otherwise the payload is silently truncated.
- **ROP under NX**: chain gadgets — `pop rdi; ret` / `pop rsi; ret` for
  arguments, a bare `ret` for 16-byte stack alignment (`movaps` otherwise
  crashes). Locate gadgets by grepping the objdump output.
- **one-shot `execve("/bin/sh")`**: search the disassembly for a `/bin/sh`
  string plus an execve gadget (one_gadget itself is not installed).

## Format string
- `%p`/`%x` leak the stack; `%n` stores a write counter. Direct-parameter
  access (`%7$n`) writes to an arbitrary address. Pin the offset by feeding
  `AAAA.%x.%x.%x` and watching where `0x41414141` surfaces.

## Heap (glibc malloc)
- UAF / double-free / overflow into the next chunk header. Leak libc with
  `puts@got`, then compute `system` / `binsh` offsets. The house-of-* and
  tcache/unsorted-bin recipes live in `kb/payloadsallthethings/`.

## Shellcode
- `asm(shellcraft.sh())` for execve /bin/sh; alphanumeric or
  bad-byte-filtered variants when a filter eats bytes (egg hunter / encoders).

## pwntools quick hits
```python
from pwn import *
io = remote(HOST, PORT)                 # or process("./prog")
io.recvuntil(b">>> ")                   # sync to the prompt before sending
io.sendline(flat(b"A" * OFFSET, p64(WIN)))   # ret2win
io.interactive()                        # cat flag*
```

## Discipline
- One variable at a time: confirm the crash offset BEFORE building the chain;
  re-derive offsets after every binary change.
- The flag is usually `cat flag*` after code execution — but read the win
  function first: some challenges print it on a condition, not a shell.
- Record the offset, the gadget addresses and the libc base in the notes
  ledger — a second attempt should not re-leak them.
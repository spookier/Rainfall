<div align="center">

# 🌧️ Rainfall

**SnowCrash was the warm-up**

This repo contains my writeups and solutions for Rainfall, the harder follow-up to [SnowCrash](https://github.com/spookier/SnowCrash)

This time, the challenge goes deeper into reverse engineering and binary exploitation: stack and heap overflows, format string vulnerabilities, GOT overwrites, shellcode and C++ virtual table hijacking

Each level requires understanding a vulnerable binary, exploiting its behavior and retrieving the next user's password to climb all the way to `end`

### Main Levels

| Level | Key Focus | Link |
|-------|-----------|------|
| 0 | Reverse engineering a hardcoded argument check | [View](./level0) |
| 1 | Stack buffer overflow and return-to-function | [View](./level1) |
| 2 | Return-address filter bypass with heap shellcode | [View](./level2) |
| 3 | Format string exploitation to overwrite a global variable | [View](./level3) |
| 4 | Precise format string writes with `%hn` | [View](./level4) |
| 5 | Format string exploitation to overwrite `exit@GOT` | [View](./level5) |
| 6 | Heap buffer overflow and function pointer overwrite | [View](./level6) |
| 7 | Heap pointer corruption and `puts@GOT` overwrite | [View](./level7) |
| 8 | Heap allocation manipulation and out-of-bounds authentication read | [View](./level8) |
| 9 | C++ virtual table hijacking and heap shellcode | [View](./level9) |

### Bonus Levels

| Level | Key Focus | Link |
|-------|-----------|------|
| Bonus 0 | Missing null terminators, stack overflow and environment shellcode | [View](./bonus0) |
| Bonus 1 | Signed integer check bypass and copy-size wraparound | [View](./bonus1) |
| Bonus 2 | Language-dependent stack overflow and environment shellcode | [View](./bonus2) |
| Bonus 3 | Empty-string authentication bypass through `atoi()` and `strcmp()` | [View](./bonus3) |

</div>

---

# Inside Each Level

- `walkthrough.md` — analysis and steps used to solve the level
- `source` — reconstructed C or C++ source for the vulnerable binary
- `flag` — the password obtained for the next user
- `resources/` — exploit scripts and helpers, where needed

The walkthroughs use Ghidra for static analysis, GDB for inspecting memory and execution, objdump for symbols and relocations, and Python for building payloads

---

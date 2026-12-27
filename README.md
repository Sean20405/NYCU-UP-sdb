# sdb

sdb is a simple instruction-level debugger for x86-64 Linux. It uses `ptrace` to control the target program and Capstone to disassemble machine code. This is a homework project for the NYCU course Advanced Programming in the UNIX Environment (Spring 2025).

![A debugging session in sdb](docs/demo.png)

## Build

sdb runs only on x86-64 Linux. On Debian or Ubuntu, install the dependencies:

```bash
sudo apt install build-essential libcapstone-dev
```

Build the debugger and the example program:

```bash
make
```

## Usage

Start sdb with a program:

```bash
./sdb examples/hello
```

If you start sdb without a program, use `load [program]` at the prompt. sdb stops at the entry point of the program and shows the next five instructions.

| Command | Action |
| --- | --- |
| `load [program]` | Load a program. This works only before a program is loaded. |
| `si` | Run one instruction. |
| `cont` | Run until the next breakpoint or the end of the program. |
| `syscall` | Run until the next breakpoint, or until a system call starts or ends. |
| `break [address]`, `b [address]` | Set a breakpoint at a hexadecimal address. |
| `breakrva [offset]` | Set a breakpoint at an offset from the load address of the program. |
| `info break` | List the breakpoints. |
| `delete [number]` | Delete a breakpoint. |
| `info reg` | Show the registers. |
| `patch [address] [hex string]` | Write bytes to memory, for example `patch 0x401018 9090`. |

## How it works

- Software breakpoints: sdb replaces the first byte of an instruction with `0xcc` (`int3`). When the program hits the breakpoint, sdb restores the original byte and moves `$rip` back. After the next step, sdb writes `0xcc` again.
- Position-independent programs: sdb reads the load address from `/proc/[pid]/maps` and adds it to the entry point in the ELF header. It then lets the dynamic linker run until the program reaches that entry point.
- System calls: sdb sets `PTRACE_O_TRACESYSGOOD`, which marks system call stops. This separates them from breakpoint stops.
- Patches and breakpoints: a patch can cover a breakpoint. sdb keeps the breakpoint and updates the byte that it restores later.

## Test sessions

The `tests` folder contains nine recorded sessions. Each `.in` file lists the commands, and the `.out` file with the same name contains the output of sdb. The part of the file name before the first hyphen is the name of the target program.

The outputs are records of this implementation, not official answers. Stack addresses, some register values, and the load address of `soyorin` change between runs.

The target programs are course material, so this repository does not include them. If you have them, put them in the current folder and replay a session:

```bash
./sdb ./rana < tests/rana-patch.in
```

The `hello-load` session starts sdb without a program.

## Limitations

- sdb does not deliver signals to the target program.
- sdb does not follow child processes or threads.
- sdb does not pass arguments to the target program.
- If a patch covers the breakpoint where the program is stopped, sdb restores the old byte at the next hit.
- If the input ends before the target program terminates, sdb prints the prompt in an endless loop. Press Ctrl+C to stop it.

#include <capstone/capstone.h>
#include <elf.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

constexpr size_t DISASM_COUNT = 5;
constexpr size_t MAX_INSN_SIZE = 15;
constexpr uint8_t INT3 = 0xcc;

struct Breakpoint {
    uint64_t addr;
    uint8_t saved_byte;  // original byte replaced by INT3
    bool active;         // false once deleted; the slot stays so that numbers never change
    bool armed;          // whether INT3 is currently written in the child
};

static pid_t child;
static uint64_t base_addr;
static std::vector<Breakpoint> breakpoints;
static int pending_rearm = -1;  // breakpoint at the current $rip, armed again after one step
static bool syscall_entering = true;

/* ---------- Child memory ---------- */

/** Read one byte from the child. Returns false if the address is not mapped. */
static bool peek_byte(uint64_t addr, uint8_t &data) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKTEXT, child, addr & ~0x7UL, nullptr);
    if (errno != 0) return false;
    data = static_cast<uint8_t>(word >> ((addr & 0x7) * 8));
    return true;
}

/** Write one byte to the child. Returns false if the address is not mapped. */
static bool poke_byte(uint64_t addr, uint8_t data) {
    uint64_t aligned = addr & ~0x7UL;
    int shift = (addr & 0x7) * 8;
    errno = 0;
    uint64_t word = ptrace(PTRACE_PEEKTEXT, child, aligned, nullptr);
    if (errno != 0) return false;
    word = (word & ~(0xffUL << shift)) | (static_cast<uint64_t>(data) << shift);
    return ptrace(PTRACE_POKETEXT, child, aligned, word) == 0;
}

/* ---------- Disassembly ---------- */

/** Print DISASM_COUNT instructions from addr, with the bytes the program had before INT3. */
static void disasm(uint64_t addr) {
    std::vector<uint8_t> code;
    uint8_t byte;
    while (code.size() < DISASM_COUNT * MAX_INSN_SIZE && peek_byte(addr + code.size(), byte)) {
        code.push_back(byte);
    }
    for (const auto &bp : breakpoints) {
        if (bp.active && bp.addr >= addr && bp.addr - addr < code.size()) {
            code[bp.addr - addr] = bp.saved_byte;
        }
    }

    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        fprintf(stderr, "Failed to initialize Capstone\n");
        return;
    }
    cs_insn *insn = nullptr;
    size_t count = cs_disasm(handle, code.data(), code.size(), addr, DISASM_COUNT, &insn);
    for (size_t i = 0; i < count; i++) {
        std::string hex;
        char temp[4];
        for (size_t j = 0; j < insn[i].size; j++) {
            snprintf(temp, sizeof(temp), "%02x ", insn[i].bytes[j]);
            hex += temp;
        }
        printf("\t0x%" PRIx64 ": %-30s %s\t%s\n", insn[i].address, hex.c_str(), insn[i].mnemonic, insn[i].op_str);
    }
    if (count < DISASM_COUNT) {
        printf("** the address is out of the range of the executable region.\n");
    }
    if (count > 0) cs_free(insn, count);
    cs_close(&handle);
}

/* ---------- Breakpoints ---------- */

static void set_breakpoint(uint64_t addr) {
    for (const auto &bp : breakpoints) {
        if (bp.active && bp.addr == addr) {
            printf("** breakpoint already exists at 0x%lx.\n", addr);
            return;
        }
    }

    uint8_t saved_byte;
    if (!peek_byte(addr, saved_byte)) {
        printf("** the target address is not valid.\n");
        return;
    }

    // Arming a breakpoint at $rip now would stop the child before it moves.
    user_regs_struct regs;
    ptrace(PTRACE_GETREGS, child, nullptr, &regs);
    if (addr == regs.rip) {
        breakpoints.push_back({addr, saved_byte, true, false});
        pending_rearm = breakpoints.size() - 1;
        printf("** set a breakpoint at $rip (0x%lx), will patch it later.\n", addr);
        return;
    }

    if (!poke_byte(addr, INT3)) {
        printf("** the target address is not valid.\n");
        return;
    }
    breakpoints.push_back({addr, saved_byte, true, true});
    printf("** set a breakpoint at 0x%lx.\n", addr);
}

static void delete_breakpoint(int idx) {
    if (idx < 0 || idx >= static_cast<int>(breakpoints.size()) || !breakpoints[idx].active) {
        printf("** breakpoint %d does not exist.\n", idx);
        return;
    }
    Breakpoint &bp = breakpoints[idx];
    if (bp.armed) poke_byte(bp.addr, bp.saved_byte);
    bp.active = bp.armed = false;
    if (idx == pending_rearm) pending_rearm = -1;
    printf("** delete breakpoint %d\n", idx);
}

static void print_breakpoints() {
    bool found = false;
    for (size_t i = 0; i < breakpoints.size(); i++) {
        if (!breakpoints[i].active) continue;
        if (!found) printf("Num\tAddress\n");
        found = true;
        printf("%zu\t0x%lx\n", i, breakpoints[i].addr);
    }
    if (!found) printf("** no breakpoints.\n");
}

static void rearm_pending() {
    if (pending_rearm < 0) return;
    breakpoints[pending_rearm].armed = poke_byte(breakpoints[pending_rearm].addr, INT3);
    pending_rearm = -1;
}

/** Restore the original byte if the child stopped at a breakpoint. Returns its index, or -1. */
static int handle_breakpoint_hit(user_regs_struct &regs) {
    for (size_t i = 0; i < breakpoints.size(); i++) {
        Breakpoint &bp = breakpoints[i];
        // $rip is one byte past INT3 if it ran, or exactly on it after a single step.
        if (!bp.armed || (bp.addr != regs.rip - 1 && bp.addr != regs.rip)) continue;

        printf("** hit a breakpoint at 0x%lx.\n", bp.addr);
        poke_byte(bp.addr, bp.saved_byte);
        bp.armed = false;
        regs.rip = bp.addr;
        ptrace(PTRACE_SETREGS, child, nullptr, &regs);
        return i;
    }
    return -1;
}

/* ---------- Commands ---------- */

/** Resume the child until the next breakpoint. */
static void cont() {
    // Step over the breakpoint at $rip first, so that it is armed again before the child runs.
    if (pending_rearm >= 0) {
        int status;
        ptrace(PTRACE_SINGLESTEP, child, nullptr, nullptr);
        waitpid(child, &status, 0);
        if (WIFSTOPPED(status)) rearm_pending();
    }
    ptrace(PTRACE_CONT, child, nullptr, nullptr);
}

static void print_regs() {
    user_regs_struct r;
    ptrace(PTRACE_GETREGS, child, nullptr, &r);
    const std::pair<const char *, unsigned long long> regs[] = {
        {"$rax", r.rax}, {"$rbx", r.rbx}, {"$rcx", r.rcx}, {"$rdx", r.rdx}, {"$rsi", r.rsi}, {"$rdi", r.rdi},
        {"$rbp", r.rbp}, {"$rsp", r.rsp}, {"$r8", r.r8},   {"$r9", r.r9},   {"$r10", r.r10}, {"$r11", r.r11},
        {"$r12", r.r12}, {"$r13", r.r13}, {"$r14", r.r14}, {"$r15", r.r15}, {"$rip", r.rip}, {"$eflags", r.eflags},
    };
    int column = 0;
    for (const auto &[name, value] : regs) {
        printf("%-8s0x%016llx%s", name, value, ++column % 3 ? "   " : "\n");
    }
}

static void patch(uint64_t addr, const std::vector<uint8_t> &data) {
    uint8_t unused;
    for (size_t i = 0; i < data.size(); i++) {
        if (!peek_byte(addr + i, unused)) {
            printf("** the target address is not valid.\n");
            return;
        }
    }
    for (size_t i = 0; i < data.size(); i++) {
        poke_byte(addr + i, data[i]);
    }
    // Breakpoints inside the patched range must survive and restore the new bytes.
    for (auto &bp : breakpoints) {
        if (bp.active && bp.addr >= addr && bp.addr - addr < data.size()) {
            bp.saved_byte = data[bp.addr - addr];
            if (bp.armed) poke_byte(bp.addr, INT3);
        }
    }
    printf("** patch memory at 0x%lx.\n", addr);
}

/* ---------- Shell ---------- */

/** Prompt for a command and split it by spaces. Exits at the end of the input. */
static std::vector<std::string> read_command() {
    printf("(sdb) ");
    std::string line;
    if (!std::getline(std::cin, line)) {
        printf("\n");
        exit(0);
    }
    std::istringstream ss(line);
    std::vector<std::string> args;
    for (std::string arg; ss >> arg;) args.push_back(arg);
    return args;
}

/** Parse a hex number, with or without the 0x prefix. */
static bool parse_hex(const std::string &str, uint64_t &value) {
    char *end;
    value = strtoull(str.c_str(), &end, 16);
    return !str.empty() && *end == '\0';
}

static bool parse_hex_bytes(const std::string &str, std::vector<uint8_t> &data) {
    if (str.size() % 2 != 0 || str.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) return false;
    for (size_t i = 0; i < str.size(); i += 2) {
        data.push_back(std::stoul(str.substr(i, 2), nullptr, 16));
    }
    return true;
}

static std::string prompt_for_program() {
    while (true) {
        auto args = read_command();
        if (args.empty()) continue;
        if (args[0] != "load") {
            printf("** please load a program first.\n");
        } else if (args.size() != 2) {
            printf("** usage: load [program]\n");
        } else if (access(args[1].c_str(), F_OK) != 0) {
            printf("** error: program '%s' not found.\n", args[1].c_str());
        } else {
            return args[1];
        }
    }
}

/** Run commands until one of them resumes the child. */
static void shell() {
    while (true) {
        auto args = read_command();
        if (args.empty()) continue;
        const std::string &cmd = args[0];
        uint64_t addr;

        if (cmd == "si") {
            syscall_entering = true;
            ptrace(PTRACE_SINGLESTEP, child, nullptr, nullptr);
            return;
        } else if (cmd == "cont") {
            syscall_entering = true;
            cont();
            return;
        } else if (cmd == "syscall") {
            ptrace(PTRACE_SYSCALL, child, nullptr, nullptr);
            return;
        } else if (cmd == "info") {
            if (args.size() == 2 && args[1] == "reg") print_regs();
            else if (args.size() == 2 && args[1] == "break") print_breakpoints();
            else printf("** usage: info [reg | break]\n");
        } else if (cmd == "break" || cmd == "b") {
            if (args.size() != 2) printf("** usage: break [address]\n");
            else if (!parse_hex(args[1], addr)) printf("** the target address is not valid.\n");
            else set_breakpoint(addr);
        } else if (cmd == "breakrva") {
            if (args.size() != 2) printf("** usage: breakrva [hex offset]\n");
            else if (!parse_hex(args[1], addr)) printf("** the target address is not valid.\n");
            else set_breakpoint(base_addr + addr);
        } else if (cmd == "delete") {
            if (args.size() != 2) printf("** usage: delete [breakpoint number]\n");
            else delete_breakpoint(atoi(args[1].c_str()));
        } else if (cmd == "patch") {
            std::vector<uint8_t> data;
            if (args.size() != 3) printf("** usage: patch [address] [hex string]\n");
            else if (!parse_hex(args[1], addr)) printf("** the target address is not valid.\n");
            else if (!parse_hex_bytes(args[2], data)) printf("** error: invalid hex string '%s'.\n", args[2].c_str());
            else patch(addr, data);
        } else {
            printf("** unknown command: %s\n", cmd.c_str());
        }
    }
}

/* ---------- Program loading ---------- */

/** Read the lowest mapped address of the child, which is the load base of the program. */
static uint64_t read_base_addr() {
    uint64_t addr = 0;
    std::string path = "/proc/" + std::to_string(child) + "/maps";
    if (FILE *maps = fopen(path.c_str(), "r")) {
        if (fscanf(maps, "%lx-", &addr) != 1) addr = 0;
        fclose(maps);
    }
    return addr;
}

/** Read the entry point of the program, relocated if it is position independent. */
static uint64_t read_entry_point(const std::string &program) {
    Elf64_Ehdr ehdr = {};
    int fd = open(program.c_str(), O_RDONLY);
    if (fd < 0 || read(fd, &ehdr, sizeof(ehdr)) != sizeof(ehdr)) {
        perror("read ELF header");
        exit(1);
    }
    close(fd);
    return ehdr.e_type == ET_DYN ? base_addr + ehdr.e_entry : ehdr.e_entry;
}

/** Let the dynamic linker finish, so that the child stops at the entry point of the program. */
static void run_to_entry_point(uint64_t entry_point) {
    user_regs_struct regs;
    ptrace(PTRACE_GETREGS, child, nullptr, &regs);
    if (regs.rip == entry_point) return;

    uint8_t saved_byte;
    int status;
    if (!peek_byte(entry_point, saved_byte) || !poke_byte(entry_point, INT3)) {
        fprintf(stderr, "Failed to stop at the entry point\n");
        exit(1);
    }
    ptrace(PTRACE_CONT, child, nullptr, nullptr);
    waitpid(child, &status, 0);
    poke_byte(entry_point, saved_byte);
    ptrace(PTRACE_GETREGS, child, nullptr, &regs);
    regs.rip = entry_point;
    ptrace(PTRACE_SETREGS, child, nullptr, &regs);
}

int main(int argc, char *argv[]) {
    // The child writes to the same terminal, so buffered output would appear out of order.
    setvbuf(stdout, nullptr, _IONBF, 0);

    if (argc > 2) {
        fprintf(stderr, "Usage: %s [program]\n", argv[0]);
        return 1;
    }
    std::string program = argc == 2 ? argv[1] : prompt_for_program();
    if (access(program.c_str(), F_OK) != 0) {
        fprintf(stderr, "Error: Program '%s' not found.\n", program.c_str());
        return 1;
    }

    child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        execl(program.c_str(), program.c_str(), nullptr);
        perror("exec");
        _exit(1);
    }

    int status;
    waitpid(child, &status, 0);
    if (!WIFSTOPPED(status)) return 1;
    ptrace(PTRACE_SETOPTIONS, child, nullptr, PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD);

    base_addr = read_base_addr();
    uint64_t entry_point = read_entry_point(program);
    run_to_entry_point(entry_point);
    printf("** program '%s' loaded. entry point: 0x%lx.\n", program.c_str(), entry_point);

    while (WIFSTOPPED(status)) {
        user_regs_struct regs;
        ptrace(PTRACE_GETREGS, child, nullptr, &regs);

        int hit = handle_breakpoint_hit(regs);
        rearm_pending();
        pending_rearm = hit;

        // PTRACE_O_TRACESYSGOOD sets bit 7 of the signal for syscall stops.
        if (WSTOPSIG(status) & 0x80) {
            regs.rip -= 2;  // size of the syscall instruction
            if (syscall_entering) {
                printf("** enter a syscall(%lld) at 0x%llx.\n", regs.orig_rax, regs.rip);
            } else {
                printf("** leave a syscall(%lld) = %lld at 0x%llx.\n", regs.orig_rax, regs.rax, regs.rip);
            }
            syscall_entering = !syscall_entering;
        }

        disasm(regs.rip);
        shell();
        if (waitpid(child, &status, 0) < 0) {
            perror("waitpid");
            return 1;
        }
    }
    printf("** the target program terminated.\n");
    return 0;
}

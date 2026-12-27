#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <iostream>
#include <string>
#include <sstream>
#include <cstring>
#include <fcntl.h>
#include <elf.h>
#include <sys/auxv.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <capstone/capstone.h>

struct Breakpoint {
    uint64_t addr;
    uint8_t saved_data;  // code replaced by 0xCC
    int status;  // 1 for active, 0 for delete, -1 for need to set again (still active)
};

Breakpoint breakpoints[256];
int breakpoint_cnt = 0;

uint64_t base_addr = 0;
uint64_t entry_point = 0;

int syscall_enter = 0x01;  // Whether the syscall is entering

bool set_breakpoint_again = false;
uint64_t set_breakpoint_again_idx = -1;  // The index of the breakpoint that was hit

int ptrace_peekbyte(pid_t pid, uint64_t addr, uint8_t *data) {
    // Aligned to least 8 bytes
    uint64_t aligned_addr = addr & (~0x7);
    errno = 0;
    long ptrace_data = ptrace(PTRACE_PEEKTEXT, pid, aligned_addr, NULL);
    if (errno == EIO) {
        return -1;
    }
    *data = (uint8_t)(ptrace_data >> ((addr & 0x7) * 8));
    return 0;
}

int ptrace_pokebyte(pid_t pid, uint64_t addr, uint8_t data) {
    // Aligned to least 8 bytes
    uint64_t aligned_addr = addr & (~0x7);
    long original_data = ptrace(PTRACE_PEEKTEXT, pid, aligned_addr, NULL);
    if (original_data == -1 && errno == EIO) {
        return -1;
    }
    long new_data = (original_data & ~(0xffL << ((addr & 0x7) * 8))) | ((long)data << ((addr & 0x7) * 8));
    if (ptrace(PTRACE_POKETEXT, pid, aligned_addr, new_data) == -1) {
        return -1;
    }
    return 0;
}

int disasm_pure(uint64_t addr, size_t n, pid_t pid) {
    csh cshandle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cshandle) != CS_ERR_OK) {
        fprintf(stderr, "Failed to initialize Capstone\n");
        return 1;
    }

    // Copy code from the child
    uint8_t *code_buffer = (uint8_t *)malloc(n * 8);
    if (!code_buffer) {
        cs_close(&cshandle);
        return 1;
    }
    size_t i;
    for (i = 0; i < n * 8; i++) {
        uint8_t data;
        if (ptrace_peekbyte(pid, addr + i, &data) != 0) {
            break;
        }
        memcpy(code_buffer + i, &data, 1);
    }

    cs_insn *insn;
    size_t count = cs_disasm(cshandle, (uint8_t *)code_buffer, i, addr, n, &insn);
    
    if (count < 0) {
        fprintf(stderr, "Failed to disassemble code\n");
        cs_close(&cshandle);
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        printf("\t0x%lx: ", insn[i].address);

        char hex_str[64] = {0};
        char temp[8];
        for (size_t j = 0; j < insn[i].size; j++) {
            sprintf(temp, "%02x ", insn[i].bytes[j]);
            strcat(hex_str, temp);
        }

        printf("%-30s %s\t%s\n", hex_str, insn[i].mnemonic, insn[i].op_str);
    }
    if (count < n) {
        printf("** the address is out of the range of the executable region.\n");
    }
    cs_free(insn, count);
    cs_close(&cshandle);

    return 0; // Return 0 on success
}

int disasm(uint64_t addr, size_t n, pid_t pid) {
    csh cshandle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cshandle) != CS_ERR_OK) {
        fprintf(stderr, "Failed to initialize Capstone\n");
        return 1;
    }

    // Copy code from the child
    uint8_t *code_buffer = (uint8_t *)malloc(n * 8);
    if (!code_buffer) {
        cs_close(&cshandle);
        return 1;
    }
    size_t i;
    for (i = 0; i < n * 8; i++) {
        uint8_t data;
        if (ptrace_peekbyte(pid, addr + i, &data) != 0) {
            break;
        }
        memcpy(code_buffer + i, &data, 1);
    }

    // Recover the original instruction at the breakpoint
    for (int i = 0; i < breakpoint_cnt; i++) {
        if (breakpoints[i].status && addr <= breakpoints[i].addr && breakpoints[i].addr < addr + n * 8) {
            memcpy(code_buffer + (breakpoints[i].addr - addr), &(breakpoints[i].saved_data), sizeof(breakpoints[i].saved_data));
        }
    }

    cs_insn *insn;
    size_t count = cs_disasm(cshandle, (uint8_t *)code_buffer, i, addr, n, &insn);
    
    if (count < 0) {
        fprintf(stderr, "Failed to disassemble code\n");
        cs_close(&cshandle);
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        printf("\t0x%lx: ", insn[i].address);

        char hex_str[64] = {0};
        char temp[8];
        for (size_t j = 0; j < insn[i].size; j++) {
            sprintf(temp, "%02x ", insn[i].bytes[j]);
            strcat(hex_str, temp);
        }

        printf("%-30s %s\t%s\n", hex_str, insn[i].mnemonic, insn[i].op_str);
    }
    if (count < n) {
        printf("** the address is out of the range of the executable region.\n");
    }
    cs_free(insn, count);
    cs_close(&cshandle);

    return 0; // Return 0 on success
}

int set_breakpoint(uint64_t target, pid_t child) {
    if (breakpoint_cnt >= 256) {
        printf("** error: too many breakpoints.\n");
        return 1;
    }

    // Check if the breakpoint already exists
    for (int i = 0; i < breakpoint_cnt; i++) {
        if (breakpoints[i].addr == target && breakpoints[i].status) {
            printf("** breakpoint already exists at 0x%lx.\n", target);
            return 1;
        }
    }

    // Get the original data
    uint8_t code;
    ptrace_peekbyte(child, target, &code);

    breakpoints[breakpoint_cnt].addr = target;
    memcpy(&(breakpoints[breakpoint_cnt].saved_data), &code, sizeof(breakpoints[breakpoint_cnt].saved_data));
    breakpoints[breakpoint_cnt].status = 1;
    breakpoint_cnt++;

    // Check if the target address is $rip. If yes, do not patch right away,
    // patch 0xCC in main just like hit a breakpoint.
    struct user_regs_struct regs;
    ptrace(PTRACE_GETREGS, child, 0, &regs);
    if (target == regs.rip) {
        printf("** set a breakpoint at $rip (0x%lx), will patch it later.\n", target);
        set_breakpoint_again = true;
        set_breakpoint_again_idx = breakpoint_cnt - 1;

        return 0;
    }

    // Patch 0xCC
    if (ptrace_pokebyte(child, target, 0xcc) != 0) {
        printf("** the target address is not valid.\n");
        return 1;
    }

    printf("** set a breakpoint at 0x%lx.\n", target);

    return 0;
}

int set_again_breakpoint(int idx, pid_t child) {
    if (idx < 0 || idx >= breakpoint_cnt || !breakpoints[idx].status) {
        printf("** breakpoint %d does not exist.\n", idx);
        return 1;
    }

    // Patch 0xCC back
    uint64_t addr = breakpoints[idx].addr;
    if (ptrace_pokebyte(child, addr, 0xcc) != 0) {
        perror("ptrace@set_again_breakpoint");
        return 1;
    }
    breakpoints[idx].status = 1;

    return 0;
}

int del_breakpoint(int idx, pid_t child) {
    if (idx < 0 || idx >= breakpoint_cnt || !breakpoints[idx].status) {
        printf("** breakpoint %d does not exist.\n", idx);
        return 1;
    }

    // Restore the original instruction
    if (ptrace_pokebyte(child, breakpoints[idx].addr, breakpoints[idx].saved_data) != 0) {
        perror("ptrace@del_breakpoint");
        return 1;
    }

    // Mark the breakpoint as inactive
    breakpoints[idx].addr = (uint64_t)nullptr;
    breakpoints[idx].status = 0;
    memset(&(breakpoints[idx].saved_data), 0, sizeof(breakpoints[idx].saved_data));

    // If the deleted breakpoint is the one that was hit, reset the flag
    if ((uint64_t)idx == set_breakpoint_again_idx) {
        set_breakpoint_again = false;
        set_breakpoint_again_idx = -1;
    }

    printf("** delete breakpoint %d\n", idx);

    return 0;
}

void print_breakpoints() {
    bool found_breakpoint = false;
    for (int i = 0; i < breakpoint_cnt; i++) {
        if (breakpoints[i].status) {
            if (!found_breakpoint) {
                printf("Num\tAddress\n");
                found_breakpoint = true;
            }
            printf("%d\t0x%lx\n", i, breakpoints[i].addr);
        }
    }
    if (!found_breakpoint) {
        printf("** no breakpoints.\n");
    }
}

int parse_cmd(std::string cmd, int* argc, char *argv[]) {
    std::stringstream ss(cmd);
    std::string s;
    while (std::getline(ss, s, ' ')) {
        if (s.empty()) continue;
        argv[*argc] = new char[s.size() + 1];
        strcpy(argv[*argc], s.c_str());
        (*argc)++;
    }
    argv[*argc] = nullptr; // Null-terminate the argument list
    return *argc;
}

int load_program(char *program) {
    while(1) {
        printf("(sdb) ");
        std::string cmd;
        std::getline(std::cin, cmd);
        int argc = 0;
        char *argv[3];
        parse_cmd(cmd, &argc, argv);
        if (strcmp(argv[0], "load") == 0) {
            if (argc == 2) {
                if (access(argv[1], F_OK) == 0) {  // Check if the program exists
                    strcpy(program, argv[1]);
                    delete[] argv[0];
                    delete[] argv[1];
                    return 0;
                }
                else {
                    printf("** error: program '%s' not found.\n", argv[1]);
                }
            }
            else {
                printf("** usage: load [program]\n");
            }
        }
        else {
            printf("** please load a program first.\n");
        }
    }
}

uint64_t get_entry_point(const char* program, pid_t pid) {
    int fd = open(program, O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    // Get entry point from the ELF header
    Elf64_Ehdr ehdr;
    if (read(fd, &ehdr, sizeof(ehdr)) != sizeof(ehdr)) {
        perror("read");
        close(fd);
        return 1;
    }

    uint64_t entry_point = ehdr.e_entry;

    // Get base address from /proc/[pid]/maps
    char maps_path[64];
    sprintf(maps_path, "/proc/%d/maps", pid);
    FILE *maps = fopen(maps_path, "r");
    if (!maps) {
        perror("fopen maps");
        return entry_point;
    }
    
    char line[256];
    bool first_line = true;
    while (fgets(line, sizeof(line), maps)) {
        if (first_line) {  // Only write first line to base_addr
            first_line = false;
            sscanf(line, "%lx-", &base_addr);
        }

    }

    fclose(maps);

    bool is_dynamic = false;
    bool pie = false;

    if (ehdr.e_type == ET_DYN) {  // PIE
        is_dynamic = true;
        pie = true;
    }
    else if (ehdr.e_type == ET_EXEC) {
        // For ET_EXEC, check if it has a dynamic segment
        if (fd >= 0) {
            lseek(fd, ehdr.e_phoff, SEEK_SET);
            for (int i = 0; i < ehdr.e_phnum; i++) {
                Elf64_Phdr phdr;
                if (read(fd, &phdr, sizeof(phdr)) == sizeof(phdr)) {
                    if (phdr.p_type == PT_DYNAMIC) {
                        is_dynamic = true;
                        break;
                    }
                }
            }
        }
    }

    close(fd);
        
    if (is_dynamic) {
        if (pie) entry_point += base_addr;

        // Set breakpoint at the entry point
        uint8_t code;
        ptrace_peekbyte(pid, entry_point, &code);

        // Patch 0xCC
        if (ptrace_pokebyte(pid, entry_point, 0xcc) != 0) {
            perror("ptrace@set_breakpoint");
            return 1;
        }
        // cont
        if (ptrace(PTRACE_CONT, pid, 0, 0) < 0) {
            perror("ptrace@cont");
            return -1;
        }
        int wait_status;
        if (waitpid(pid, &wait_status, 0) < 0) {
            perror("waitpid");
            return 1;
        }
        // write code back to the entry point
        if (ptrace_pokebyte(pid, entry_point, code) != 0) {
            perror("ptrace@del_breakpoint");
            return 1;
        }

        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, pid, 0, &regs);
        regs.rip = entry_point;  // Set $rip to the entry point
        if (ptrace(PTRACE_SETREGS, pid, 0, &regs) < 0) {
            perror("ptrace@setregs");
            return -1;
        }
    }
    
    printf("** program '%s' loaded. entry point: 0x%lx.\n", program, entry_point);
    return entry_point;
}

int si(pid_t child) {
    if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) {
        perror("ptrace@si");
        return -1;
    }

    return 0;
}

int cont(pid_t child) {
    csh cshandle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cshandle) != CS_ERR_OK) {
        fprintf(stderr, "Failed to initialize Capstone\n");
        return 1;
    }

    // Copy code from the child
    uint8_t *code_buffer = (uint8_t *)malloc(2 * 8);
    if (!code_buffer) {
        cs_close(&cshandle);
        return 1;
    }
    for (size_t i = 0; i < 2 * 8; i += 8) {
        uint64_t data = ptrace(PTRACE_PEEKTEXT, child, breakpoints[set_breakpoint_again_idx].addr + i, NULL);
        memcpy(code_buffer + i, &data, 8);
    }

    cs_insn *insn;
    size_t count = cs_disasm(cshandle, (uint8_t *)code_buffer, 2 * 8, breakpoints[set_breakpoint_again_idx].addr, 2, &insn);
    
    if (count < 0) {
        fprintf(stderr, "Failed to disassemble code\n");
        cs_close(&cshandle);
        return 1;
    }

    // run si, set the breakpoint again.
    if (set_breakpoint_again) {
        if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) {
            perror("ptrace@cont (si)");
            return -1;
        }

        int step_status;
        if (waitpid(child, &step_status, 0) < 0) {
            perror("waitpid after singlestep");
            return -1;
        }

        if (WIFSTOPPED(step_status)){
            if (set_again_breakpoint(set_breakpoint_again_idx, child) != 0) {
                perror("cont@set_again_breakpoint");
                return -1;
            }
            set_breakpoint_again = false;
            set_breakpoint_again_idx = -1;
        }
    }

    cs_free(insn, count);
    cs_close(&cshandle);

    if (ptrace(PTRACE_CONT, child, 0, 0) < 0) {
        perror("ptrace@cont");
        return -1;
    }

    return 0;
}

void print_regs(struct user_regs_struct *regs) {
    printf("%-8s0x%016llx   %-8s0x%016llx   %-8s0x%016llx\n", 
           "$rax", regs->rax, "$rbx", regs->rbx, "$rcx", regs->rcx);
    printf("%-8s0x%016llx   %-8s0x%016llx   %-8s0x%016llx\n", 
           "$rdx", regs->rdx, "$rsi", regs->rsi, "$rdi", regs->rdi);
    printf("%-8s0x%016llx   %-8s0x%016llx   %-8s0x%016llx\n", 
           "$rbp", regs->rbp, "$rsp", regs->rsp, "$r8", regs->r8);
    printf("%-8s0x%016llx   %-8s0x%016llx   %-8s0x%016llx\n", 
           "$r9", regs->r9, "$r10", regs->r10, "$r11", regs->r11);
    printf("%-8s0x%016llx   %-8s0x%016llx   %-8s0x%016llx\n", 
           "$r12", regs->r12, "$r13", regs->r13, "$r14", regs->r14);
    printf("%-8s0x%016llx   %-8s0x%016llx   %-8s0x%016llx\n", 
           "$r15", regs->r15, "$rip", regs->rip, "$eflags", regs->eflags);
}

/**
 * Patches the memory at the specified address in the child process.
 * 
 * @param addr The address in the child process to patch.
 * @param data Pointer to the data to write.
 * @param size The size of the data to write (in bytes).
 * @param child The PID of the child process.
 */
int patch(uint64_t addr, uint8_t *data, int size, pid_t child) {
    for (int i=0; i<size; i++) {
        if (ptrace_pokebyte(child, addr + i, data[i]) != 0) {
            printf("** the target address is not valid.\n");
            return 1;
        }
    }
    

    // Write the new instruction to breakpoint and set again
    for (int i = 0; i < breakpoint_cnt; i++) {
        if (breakpoints[i].status == 1 && addr <= breakpoints[i].addr && breakpoints[i].addr < addr + size) {
            memcpy(&(breakpoints[i].saved_data), &data[breakpoints[i].addr - addr], sizeof(breakpoints[i].saved_data));
            
            set_again_breakpoint(i, child);
        }
    }

    printf("** patch memory at 0x%lx.\n", addr);
    return 0;
}

void sdb_shell(pid_t child) {
    while(1) {
        printf("(sdb) ");
        std::string cmd;
        std::getline(std::cin, cmd);
        int argc = 0;
        char *argv_cmd[4];
        parse_cmd(cmd, &argc, argv_cmd);
        
        if (argc == 0) continue;
        else if (strcmp(argv_cmd[0], "si") == 0) {
            si(child);
            return;
        }
        else if (strcmp(argv_cmd[0], "cont") == 0) {
            cont(child);
            return;
        }
        else if (strcmp(argv_cmd[0], "info") == 0) {
            if (argc == 2 && strcmp(argv_cmd[1], "reg") == 0) {
                struct user_regs_struct regs;
                ptrace(PTRACE_GETREGS, child, 0, &regs);
                
                print_regs(&regs);
            }
            else if (argc == 2 && strcmp(argv_cmd[1], "break") == 0) {
                print_breakpoints();
            }
            else {
                printf("** usage: info [reg | break]\n");
            }
        }
        else if (strcmp(argv_cmd[0], "break") == 0 || strcmp(argv_cmd[0], "b") == 0) {
            if (argc != 2) {
                printf("** usage: break [address]\n");
                continue;
            }

            // Address conversion
            uint64_t addr;
            char* endptr;
            if (strncmp(argv_cmd[1], "0x", 2) == 0) {
                addr = strtoull(argv_cmd[1] + 2, &endptr, 16);
            }
            else {
                addr = strtoull(argv_cmd[1], &endptr, 16);
            }
            if (*endptr != '\0') {
                printf("** the target address is not valid.\n");
                continue;
            }
            
            set_breakpoint(addr, child);
        }
        else if (strcmp(argv_cmd[0], "breakrva") == 0) {
            if (argc != 2) {
                printf("** usage: breakrva [hex offset]\n");
                continue;
            }

            // Address conversion
            uint64_t addr = base_addr;
            char* endptr;
            if (strncmp(argv_cmd[1], "0x", 2) == 0) {
                addr += strtoull(argv_cmd[1] + 2, &endptr, 16);
            }
            else {
                addr += strtoull(argv_cmd[1], &endptr, 16);
            }
            if (*endptr != '\0') {
                printf("** the target address is not valid.\n");
                continue;
            }

            set_breakpoint(addr, child);
        }
        else if (strcmp(argv_cmd[0], "delete") == 0) {
            if (argc != 2) {
                printf("** usage: delete [breakpoint number]\n");
                continue;
            }

            int idx = atoi(argv_cmd[1]);
            del_breakpoint(idx, child);
        }
        else if (strcmp(argv_cmd[0], "patch") == 0) {
            if (argc != 3) {
                printf("** usage: patch [address] [hex string]\n");
                continue;
            }

            // Address conversion
            uint64_t addr;
            char* endptr;
            if (strncmp(argv_cmd[1], "0x", 2) == 0) {
                addr = strtoull(argv_cmd[1] + 2, &endptr, 16);
            }
            else {
                addr = strtoull(argv_cmd[1], &endptr, 16);
            }
            if (*endptr != '\0') {
                printf("** the target address is not valid.\n");
                continue;
            }

            // Hex string conversion
            std::string hex_str = argv_cmd[2];
            int size = hex_str.size() / 2;
            if (hex_str.size() % 2 != 0) {
                printf("** error: invalid hex string '%s'.\n", argv_cmd[2]);
                continue;
            }
            uint8_t data[1040] = {0};  // Initialize to zero
            for (int i = 0; i < size; i++) {
                std::string byte_str = hex_str.substr(i * 2, 2);
                data[i] = static_cast<uint8_t>(strtol(byte_str.c_str(), &endptr, 16));
                if (*endptr != '\0') {
                    printf("** error: invalid hex string '%s'.\n", argv_cmd[2]);
                    break;
                }
            }

            patch(addr, data, size, child);
        }
        else if (strcmp(argv_cmd[0], "syscall") == 0) {
            if (ptrace(PTRACE_SYSCALL, child, 0, 0) < 0) {
                perror("ptrace@syscall");
                return;
            }
            return;
        }
        else if (strcmp(argv_cmd[0], "dsm_pure") == 0) { // For debug
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, child, 0, &regs);

            disasm_pure(regs.rip, 5, child);
        }
        else {
            printf("** unknown command: %s\n", argv_cmd[0]);
        }
    }
}

int main(int argc, char *argv[]) {
    if (argc > 2) {
        fprintf(stderr, "Usage: %s [program]\n", argv[0]);
        return 1;
    }
    else if (argc < 2) {
        char program[256];
        if (load_program(program) != 0) {
            return 1;
        }
        argv[1] = program;
    }
    else {
        if (access(argv[1], F_OK) != 0) {  // Check if the program exists
            fprintf(stderr, "Error: Program '%s' not found.\n", argv[1]);
            return 1;
        }
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        exit(1);
    }
    if (child == 0) {  // Child process
        if(ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) {
            perror("ptrace@child");
            return 1;
        }
        execvp(argv[1], argv + 1);
        // Should not reach here. If execvp fails, we will return an error. 
        perror("execvp");
        return 1;
    }
    else {  // Parent process
        int wait_status;
        if(waitpid(child, &wait_status, 0) < 0) {
            perror("waitpid");
            return 1;
        }

        // Kill child on exit & identify syscalls
        ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD); 

        entry_point = get_entry_point(argv[1], child);
        while (WIFSTOPPED(wait_status)) {
            // Get $rip
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, child, 0, &regs);

            ptrace(PTRACE_GETREGS, child, 0, &regs);

            // Check whether the current stop is due to a breakpoint
            int breakpoint_idx = -1;
            for (int i = 0; i < breakpoint_cnt; i++) {
                if (breakpoints[i].status == 1 && regs.rip - 1 == breakpoints[i].addr) {
                    breakpoint_idx = i;
                    printf("** hit a breakpoint at 0x%lx.\n", breakpoints[i].addr);

                    // Restore the original instruction
                    if (ptrace_pokebyte(child, breakpoints[i].addr, breakpoints[i].saved_data) != 0) {
                        perror("ptrace@restore_breakpoint_instr");
                        return 1;
                    }
                    breakpoints[i].status = -1;  // Mark the breakpoint as need set again
                    
                    // Rerun the instruction
                    regs.rip = regs.rip - 1;
                    ptrace(PTRACE_SETREGS, child, 0, &regs);

                    struct user_regs_struct regs_new;
                    ptrace(PTRACE_GETREGS, child, 0, &regs_new);

                    break;
                }
                else if (breakpoints[i].status == 1 && regs.rip == breakpoints[i].addr) {
                    breakpoint_idx = i;
                    printf("** hit a breakpoint at 0x%lx.\n", breakpoints[i].addr);

                    // Restore the original instruction
                    if (ptrace_pokebyte(child, breakpoints[i].addr, breakpoints[i].saved_data) != 0) {
                        perror("ptrace@set_breakpoint");
                        return 1;
                    }
                    breakpoints[i].status = -1;  // Mark the breakpoint as need set again

                    break;
                }
            }

            // Recover the last breakpoint if it was hit
            if (set_breakpoint_again) {
                if (set_again_breakpoint(set_breakpoint_again_idx, child) != 0) {
                    perror("main@set_again_breakpoint");
                    return -1;
                }
                set_breakpoint_again = false;
                set_breakpoint_again_idx = -1;
            }

            // Check the stop is due to a syscall
            if (WSTOPSIG(wait_status) & 0x80) {  // Syscall stop
                regs.rip -= 2;  // Adjust $rip to point to the syscall instruction
                if (syscall_enter) {
                    // print(** enter a syscall([nr]) at [hex address]).
                    printf("** enter a syscall(%lld) at 0x%llx.\n", regs.orig_rax, regs.rip);
                }
                else {
                    // ** leave a syscall([nr]) = [ret] at [hex address]
                    printf("** leave a syscall(%lld) = %lld at 0x%llx.\n", regs.orig_rax, regs.rax, regs.rip);
                }
                syscall_enter ^= 01;
            }
            
            disasm(regs.rip, 5, child);

            // If a breakpoint was hit on last command, we need to set it again
            if (WIFSTOPPED(wait_status) && breakpoint_idx != -1) {
                set_breakpoint_again = true;
                set_breakpoint_again_idx = breakpoint_idx;
            }

            sdb_shell(child);          

            if (waitpid(child, &wait_status, 0) < 0) {
                perror("waitpid");
                return 1;
            }
        }

        if (WIFEXITED(wait_status)) {
            printf("** the target program terminated.\n");
        }
    }

    return 0;
}
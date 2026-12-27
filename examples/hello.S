.intel_syntax noprefix
.global _start

.text
_start:
    mov eax, 1                  # write(1, msg, len)
    mov edi, 1
    lea rsi, [rip + msg]
    mov edx, OFFSET len
    syscall
    mov eax, 60                 # exit(0)
    xor edi, edi
    syscall

.data
msg:
    .ascii "hello world!\n"
.set len, . - msg

.section .note.GNU-stack, "", @progbits

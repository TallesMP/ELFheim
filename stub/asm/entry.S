.intel_syntax noprefix
.section .bootstrap,"ax"
.global image_start
image_start:
    jmp bootstrap
    .balign 8
    .ascii "ELFHRUN4"
    .quad 0, 0, 0
    .quad sealed_start, code_end
    .quad 0, 0, 0, 0, 0, 0, 0
    .quad 1000, 2000
    .zero 32
    .zero 32
    .zero 512
    .zero 16

bootstrap:
    cld
    mov r15, rsp
    and rsp, -16
    sub rsp, 256
    mov [rsp + 232], rdx
    lea r12, [rip + image_start]
    call harden
    mov rax, [r12 + 16]
    cmp rax, 4096
    jb fatal
    cmp rax, 16777216
    ja fatal
    test eax, 4095
    jnz fatal
    lea rcx, [rip + sealed_start]
    sub rcx, r12
    cmp rcx, [r12 + 40]
    jne fatal
    lea rcx, [rip + code_end]
    sub rcx, r12
    cmp rcx, [r12 + 48]
    jne fatal
    cmp rax, rcx
    jbe fatal
    mov rax, [r12 + 64]
    add rax, [r12 + 16]
    jc fatal
    cmp rax, [r12 + 56]
    jne fatal
    xor ecx, ecx
.Lboot_path:
    mov al, [r12 + rcx + 704]
    xor al, [r12 + rcx + 128]
    mov [rsp + rcx], al
    inc ecx
    cmp ecx, 16
    jb .Lboot_path
    mov eax, 257
    mov rdi, -100
    mov rsi, rsp
    mov edx, 0x80000
    xor r10d, r10d
    syscall
    test rax, rax
    js fatal
    mov [rsp + 192], rax
    mov rdi, rax
    mov eax, 8
    xor esi, esi
    mov edx, 2
    syscall
    cmp rax, [r12 + 56]
    jne fatal
    mov eax, 9
    xor edi, edi
    mov rsi, [r12 + 56]
    mov edx, 1
    mov r10d, 2
    mov r8, [rsp + 192]
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae fatal
    mov r13, rax
    mov eax, 3
    mov rdi, [rsp + 192]
    syscall
    mov rdi, r13
    mov rsi, [r12 + 64]
    lea rdx, [rsp + 32]
    call sha256
    lea rsi, [r12 + 128]
    mov rdi, rsp
    mov ecx, 32
    rep movsb
    mov rdi, rsp
    mov esi, 64
    lea rdx, [rsp + 64]
    call sha256
    mov eax, 9
    xor edi, edi
    mov rsi, [r12 + 16]
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae fatal
    mov r14, rax
    mov rdi, rax
    mov rsi, r12
    mov rcx, [r12 + 16]
    rep movsb
    mov rsi, [r12 + 40]
    mov rdx, [r12 + 16]
    sub rdx, rsi
    add rsi, r14
    lea rdi, [rsp + 64]
    call cipher
    mov rdi, r14
    mov rsi, r12
    mov rdx, r13
    call authenticate
    test eax, eax
    jz fatal
    mov eax, 10
    mov rdi, r14
    mov rsi, [r12 + 16]
    mov edx, 5
    syscall
    test rax, rax
    jnz fatal
    lea rax, [rip + runtime_entry]
    sub rax, r12
    add rax, r14
    mov rdi, r14
    mov rsi, r12
    mov rdx, r13
    call rax
    mov r10, rax
    mov rdx, [rsp + 232]
    mov rdi, rsp
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov rsp, r15
    xor ebp, ebp
    jmp r10

harden:
    sub rsp, 24
    mov qword ptr [rsp], 0
    mov qword ptr [rsp + 8], 0
    mov eax, 160
    mov edi, 4
    mov rsi, rsp
    syscall
    test rax, rax
    jnz fatal
    mov eax, 157
    mov edi, 4
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    syscall
    test rax, rax
    jnz fatal
    add rsp, 24
    ret

fatal:
    xor ebx, ebx
    xor ebp, ebp
    xor esi, esi
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d
    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8
    pxor xmm9, xmm9
    pxor xmm10, xmm10
    pxor xmm11, xmm11
    pxor xmm12, xmm12
    pxor xmm13, xmm13
    pxor xmm14, xmm14
    pxor xmm15, xmm15
    mov eax, 231
    xor edi, edi
    syscall
    ud2

cipher:
    push rbx
    push r12
    push r13
    sub rsp, 80
    mov rbx, rsi
    mov r12, rdx
    mov rsi, rdi
    mov rdi, rsp
    mov ecx, 32
    rep movsb
    mov qword ptr [rsp + 32], 0
.Lcipher_block:
    test r12, r12
    jz .Lcipher_done
    mov rdi, rsp
    mov esi, 40
    lea rdx, [rsp + 40]
    call sha256
    mov r13d, 32
    cmp r12, r13
    cmovb r13, r12
    xor ecx, ecx
.Lcipher_byte:
    mov al, [rsp + rcx + 40]
    xor [rbx + rcx], al
    inc rcx
    cmp rcx, r13
    jb .Lcipher_byte
    add rbx, r13
    sub r12, r13
    inc qword ptr [rsp + 32]
    jmp .Lcipher_block
.Lcipher_done:
    mov rdi, rsp
    xor eax, eax
    mov ecx, 10
    rep stosq
    add rsp, 80
    pop r13
    pop r12
    pop rbx
    ret

.include "sha256.S"
.include "rsa.S"
.include "authenticate.S"

.section .sealed,"ax"
.include "runtime.S"
.include "antidebug.S"

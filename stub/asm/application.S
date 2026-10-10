restore_application:
    push rbx
    push rbp
    push r15
    sub rsp, 96
    mov r15, [r12 + 720]
    test r15, r15
    jz fatal
    cmp r15, 256
    ja fatal
    mov rbp, [r12 + 728]
    cmp rbp, [r12 + 48]
    jb fatal
    mov rax, r15
    shl rax, 5
    add rax, rbp
    jc fatal
    cmp rax, [r12 + 16]
    ja fatal
    add rbp, r12
.Lrestore_region:
    mov rax, [rbp + 8]
    test rax, rax
    jz fatal
    add rax, [rbp + 16]
    jc fatal
    cmp rax, [r12 + 64]
    ja fatal
    mov rax, [rbp + 24]
    cmp rax, 4
    je .Lrestore_flags_valid
    cmp rax, 5
    jne fatal
.Lrestore_flags_valid:
    mov rax, [rbp]
    mov [rsp + 32], rax
    add rax, [rbp + 8]
    jc fatal
    shr rax, 47
    jnz fatal
    mov rax, [rbp + 8]
    mov [rsp + 40], rax
    mov rax, 0x3550504148464c45
    mov [rsp + 48], rax
    mov rdi, rsp
    lea rsi, [r12 + 128]
    mov ecx, 32
    rep movsb
    mov rdi, rsp
    mov esi, 56
    lea rdx, [rsp + 64]
    call sha256
    mov rbx, r13
    sub rbx, [r12 + 24]
    add rbx, [rbp]
    mov rax, rbx
    add rax, [rbp + 8]
    jc fatal
    shr rax, 47
    jnz fatal
    mov rdi, rbx
    and rdi, -4096
    mov rsi, rbx
    add rsi, [rbp + 8]
    jc fatal
    add rsi, 4095
    jc fatal
    and rsi, -4096
    sub rsi, rdi
    mov eax, 10
    mov edx, 3
    syscall
    test rax, rax
    jnz fatal
    lea rdi, [rsp + 64]
    mov rsi, rbx
    mov rdx, [rbp + 8]
    call cipher
    mov rdi, rbx
    and rdi, -4096
    mov rsi, rbx
    add rsi, [rbp + 8]
    add rsi, 4095
    and rsi, -4096
    sub rsi, rdi
    mov edx, 1
    test byte ptr [rbp + 24], 1
    jz .Lrestore_protect
    mov edx, 5
.Lrestore_protect:
    mov eax, 10
    syscall
    test rax, rax
    jnz fatal
    add rbp, 32
    dec r15
    jnz .Lrestore_region
    add rsp, 96
    pop r15
    pop rbp
    pop rbx
    ret

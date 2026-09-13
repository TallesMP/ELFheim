authenticate:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 424
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rsi, [r12 + 104]
    mov rdx, rsp
    call reconstruct
    test eax, eax
    jz .Lauth_bad
    mov rdi, rsp
    mov esi, 264
    lea rdx, [rsp + 384]
    call sha256
    lea rsi, [rsp + 384]
    lea rdi, [r13 + 160]
    mov ecx, 32
    repe cmpsb
    jne .Lauth_bad
    lea rdi, [rsp + 272]
    call sha_init
    lea rdi, [rsp + 272]
    lea rsi, [r12 + 128]
    mov edx, 32
    call sha_update
    lea rdi, [rsp + 272]
    mov rsi, r14
    mov rdx, [r12 + 64]
    add rdx, 192
    call sha_update
    lea rdi, [rsp + 272]
    lea rsi, [rip + signature_zero]
    mov edx, 512
    call sha_update
    mov rax, [r12 + 64]
    add rax, 704
    lea rsi, [r14 + rax]
    mov rdx, [r12 + 56]
    sub rdx, rax
    lea rdi, [rsp + 272]
    call sha_update
    lea rdi, [rsp + 272]
    lea rsi, [rsp + 384]
    call sha_final
    mov rdi, rsp
    lea rsi, [r12 + 192]
    lea rdx, [rsp + 384]
    call rsa_verify
    mov r15d, eax
    jmp .Lauth_done
.Lauth_bad:
    xor r15d, r15d
.Lauth_done:
    mov rdi, rsp
    xor eax, eax
    mov ecx, 53
    rep stosq
    mov eax, r15d
    add rsp, 424
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.macro dispatch state
    mov eax, \state
    xor eax, [r12 + 128]
    rol eax, 7
    mov [rsp + 1024], eax
    jmp .Lverify_dispatch
.endm

runtime_entry:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov eax, 9
    xor edi, edi
    mov esi, 135168
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae fatal
    mov rbp, rax
    lea rbx, [rax + 4096]
    mov eax, 10
    mov rdi, rbp
    mov esi, 4096
    xor edx, edx
    syscall
    test rax, rax
    jnz fatal
    call verify_license
    test eax, eax
    jz fatal
    call restore_application
    call verify_all
    mov qword ptr [rsp], -1
    mov eax, 14
    mov edi, 2
    mov rsi, rsp
    lea rdx, [rsp + 8]
    mov r10d, 8
    syscall
    test rax, rax
    jnz fatal
    mov eax, 56
    mov edi, 0x10900
    lea rsi, [rbp + 135168]
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    syscall
    test rax, rax
    js fatal
    jz monitor_entry
    mov eax, 14
    mov edi, 2
    lea rsi, [rsp + 8]
    xor edx, edx
    mov r10d, 8
    syscall
    test rax, rax
    jnz fatal
    mov qword ptr [rsp + 16], 30
    mov qword ptr [rsp + 24], 0
.Lmonitor_wait:
    cmp dword ptr [rbx], 1
    je .Lmonitor_ready
    mov eax, 202
    mov rdi, rbx
    mov esi, 128
    xor edx, edx
    lea r10, [rsp + 16]
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -4
    je .Lmonitor_wait
    cmp rax, -11
    je .Lmonitor_wait
    test rax, rax
    jnz fatal
    jmp .Lmonitor_wait
.Lmonitor_ready:
    mov rax, r13
    sub rax, [r12 + 24]
    add rax, [r12 + 32]
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

monitor_entry:
    sub rsp, 32
    call verify_all
    mov dword ptr [rbx], 1
    mov eax, 202
    mov rdi, rbx
    mov esi, 129
    mov edx, 1
    syscall
.Lmonitor_cycle:
    mov eax, 318
    mov rdi, rsp
    mov esi, 8
    xor edx, edx
    syscall
    cmp rax, 8
    jne fatal
    mov rax, [rsp]
    xor edx, edx
    mov rcx, [r12 + 120]
    inc rcx
    div rcx
    mov rax, rdx
    add rax, [r12 + 112]
    xor edx, edx
    mov ecx, 1000
    div rcx
    mov [rsp], rax
    imul rdx, rdx, 1000000
    mov [rsp + 8], rdx
.Lmonitor_sleep:
    mov eax, 35
    mov rdi, rsp
    mov rsi, rsp
    syscall
    cmp rax, -4
    je .Lmonitor_sleep
    test rax, rax
    jnz fatal
    call verify_all
    jmp .Lmonitor_cycle

verify_all:
    push rbp
    push r15
    sub rsp, 1032
    dispatch 0xa1
.Lverify_dispatch:
    mov eax, [rsp + 1024]
    ror eax, 7
    xor eax, [r12 + 128]
    cmp eax, 0xa1
    je .Lverify_debug
    cmp eax, 0x3c
    je .Lverify_root
    cmp eax, 0x77
    je .Lverify_disk
    cmp eax, 0x12
    je .Lverify_memory
    cmp eax, 0x5b
    je .Lverify_license
    cmp eax, 0xff
    je .Lverify_done
    jmp .Lverify_bad
.Lverify_debug:
    mov eax, 157
    mov edi, 3
    xor esi, esi
    syscall
    test rax, rax
    jnz .Lverify_bad
    call antidebug
    test eax, eax
    jz .Lverify_bad
    mov rax, [r12 + 128]
    lea rdx, [rax + 1]
    imul rax, rdx
    test al, 1
    jz .Lverify_real
    call decoy_signature
    jmp .Lverify_bad
.Lverify_real:
    dispatch 0x3c
.Lverify_root:
    mov rdi, r12
    mov rsi, [r12 + 104]
    lea rdx, [rsp + 112]
    call reconstruct
    test eax, eax
    jz .Lverify_bad
    lea rdi, [rsp + 112]
    mov esi, 264
    lea rdx, [rsp + 640]
    call sha256
    lea rsi, [rsp + 640]
    lea rdi, [r13 + 160]
    mov ecx, 32
    repe cmpsb
    jne .Lverify_bad
    dispatch 0x77
.Lverify_disk:
    mov rdi, rsp
    call sha_init
    mov rdi, rsp
    lea rsi, [r12 + 128]
    mov edx, 32
    call sha_update
    mov rdi, rsp
    mov rsi, r14
    mov rdx, [r12 + 64]
    add rdx, 192
    call sha_update
    mov rdi, rsp
    lea rsi, [rip + signature_zero]
    mov edx, 512
    call sha_update
    mov rax, [r12 + 64]
    add rax, 704
    lea rsi, [r14 + rax]
    mov rdx, [r12 + 56]
    sub rdx, rax
    mov rdi, rsp
    call sha_update
    mov rdi, rsp
    lea rsi, [rsp + 640]
    call sha_final
    lea rdi, [rsp + 112]
    lea rsi, [r12 + 192]
    lea rdx, [rsp + 640]
    call rsa_verify
    test eax, eax
    jz .Lverify_bad
    mov rsi, r13
    mov rdi, r14
    add rdi, [r12 + 64]
    mov rcx, [r12 + 16]
    repe cmpsb
    jne .Lverify_bad
    dispatch 0x12
.Lverify_memory:
    mov rdi, rsp
    call sha_init
    mov rdi, rsp
    lea rsi, [r12 + 128]
    mov edx, 32
    call sha_update
    mov rbp, [r12 + 80]
    add rbp, r12
    mov r15, [r12 + 72]
.Lverify_region:
    test r15, r15
    jz .Lverify_stub
    mov rsi, r13
    sub rsi, [r12 + 24]
    add rsi, [rbp]
    mov rdx, [rbp + 8]
    mov rdi, rsp
    call sha_update
    add rbp, 24
    dec r15
    jmp .Lverify_region
.Lverify_stub:
    mov rdi, rsp
    mov rsi, r12
    mov edx, 192
    call sha_update
    mov rdi, rsp
    lea rsi, [rip + signature_zero]
    mov edx, 512
    call sha_update
    mov rdi, rsp
    lea rsi, [r12 + 704]
    mov rdx, [r12 + 16]
    sub rdx, 704
    call sha_update
    mov rdi, rsp
    lea rsi, [rsp + 640]
    call sha_final
    lea rdi, [rsp + 112]
    lea rsi, [r12 + 448]
    lea rdx, [rsp + 640]
    call rsa_verify
    test eax, eax
    jz .Lverify_bad
    dispatch 0x5b
.Lverify_license:
    call verify_license
    test eax, eax
    jz .Lverify_bad
    dispatch 0xff
.Lverify_done:
    add rsp, 1032
    pop r15
    pop rbp
    ret
.Lverify_bad:
    jmp fatal

verify_license:
    push rbp
    sub rsp, 304
    mov rdi, r12
    mov rsi, [r12 + 96]
    mov rdx, rsp
    call reconstruct
    test eax, eax
    jz .Llicense_bad
    mov rbp, [r12 + 88]
    cmp rbp, [r12 + 48]
    jb .Llicense_bad
    mov rax, rbp
    add rax, 290
    jc .Llicense_bad
    cmp rax, [r12 + 16]
    ja .Llicense_bad
    add rbp, r12
    cmp dword ptr [rbp], 0x48464c45
    jne .Llicense_bad
    cmp word ptr [rbp + 4], 1
    jne .Llicense_bad
    mov rdi, rbp
    mov esi, 34
    lea rdx, [rsp + 272]
    call sha256
    mov rdi, rsp
    lea rsi, [rbp + 34]
    lea rdx, [rsp + 272]
    call rsa_verify
    test eax, eax
    jz .Llicense_bad
    mov eax, 201
    xor edi, edi
    syscall
    test rax, rax
    js .Llicense_bad
    cmp rax, [rbp + 18]
    jl .Llicense_bad
    cmp rax, [rbp + 26]
    jg .Llicense_bad
    cmp rax, [rbx + 8]
    jl .Llicense_bad
    mov [rbx + 8], rax
    mov eax, 1
    jmp .Llicense_done
.Llicense_bad:
    xor eax, eax
.Llicense_done:
    add rsp, 304
    pop rbp
    ret

decoy_signature:
    mov rax, [r12 + 128]
    xor eax, 0x48464c45
    rol rax, 13
    imul rax, rax, 31
    cmp eax, 0x1337
    sete al
    ret

.section .bootstrap,"ax"
reconstruct:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 264
    mov rbx, rdi
    mov rbp, rdx
    mov r12, rsi
    mov rdi, rsp
    xor eax, eax
    mov ecx, 33
    rep stosq
    cmp r12, [rbx + 48]
    jb .Lkey_bad
    cmp r12, [rbx + 16]
    jae .Lkey_bad
    lea rax, [r12 + 8]
    cmp rax, [rbx + 16]
    ja .Lkey_bad
    add r12, rbx
    mov r13, [r12]
    cmp r13, 1
    jb .Lkey_bad
    cmp r13, 32
    ja .Lkey_bad
    imul rax, r13, 24
    add rax, r12
    add rax, 8
    sub rax, rbx
    cmp rax, [rbx + 16]
    ja .Lkey_bad
    add r12, 8
    mov r15, [rbx + 128]
    xor r14d, r14d
.Lkey_fragment:
    mov r8, [r12]
    ror r8, 17
    xor r8, r15
    mov r9, [r12 + 8]
    ror r9, 29
    xor r9, r15
    mov r10, [r12 + 16]
    ror r10, 41
    xor r10, r15
    cmp r9, 1
    jb .Lkey_bad
    cmp r9, 264
    ja .Lkey_bad
    cmp r10, 264
    jae .Lkey_bad
    lea rax, [r9 + r10]
    cmp rax, 264
    ja .Lkey_bad
    cmp r8, [rbx + 48]
    jb .Lkey_bad
    mov rax, r8
    add rax, r9
    jc .Lkey_bad
    cmp rax, [rbx + 16]
    ja .Lkey_bad
    add r8, rbx
.Lkey_byte:
    cmp byte ptr [rsp + r10], 0
    jne .Lkey_bad
    mov byte ptr [rsp + r10], 1
    mov eax, r10d
    and eax, 31
    mov dl, [r8]
    xor dl, [rbx + rax + 128]
    mov [rbp + r10], dl
    inc r14
    inc r8
    inc r10
    dec r9
    jnz .Lkey_byte
    add r12, 24
    dec r13
    jnz .Lkey_fragment
    cmp r14, 264
    jne .Lkey_bad
    mov r14d, 1
    jmp .Lkey_done
.Lkey_bad:
    xor r14d, r14d
.Lkey_done:
    mov eax, r14d
    add rsp, 264
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

signature_zero:
    .zero 512
.section .sealed,"ax"

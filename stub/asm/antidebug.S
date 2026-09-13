antidebug:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8328
    mov rax, 0x65732f636f72702f
    mov [rsp], rax
    mov rax, 0x006b7361742f666c
    mov [rsp + 8], rax
    mov rax, 0x0000737574617473
    mov [rsp + 16], rax
    mov eax, 257
    mov rdi, -100
    mov rsi, rsp
    mov edx, 0x90000
    xor r10d, r10d
    syscall
    test rax, rax
    js .Ldebug_bad
    mov r12, rax
.Ldebug_directory:
    mov eax, 217
    mov rdi, r12
    lea rsi, [rsp + 64]
    mov edx, 4096
    syscall
    cmp rax, -4
    je .Ldebug_directory
    test rax, rax
    js .Ldebug_close_bad
    jz .Ldebug_timing
    lea r13, [rsp + 64]
    lea r14, [r13 + rax]
.Ldebug_entry:
    lea rax, [r13 + 20]
    cmp rax, r14
    ja .Ldebug_close_bad
    movzx eax, word ptr [r13 + 16]
    cmp eax, 20
    jb .Ldebug_close_bad
    lea rbp, [r13 + rax]
    cmp rbp, r14
    ja .Ldebug_close_bad
    lea rsi, [r13 + 19]
    mov rax, rsi
.Ldebug_name:
    cmp rax, rbp
    jae .Ldebug_close_bad
    mov dl, [rax]
    test dl, dl
    jz .Ldebug_task
    sub dl, '0'
    cmp dl, 9
    ja .Ldebug_next
    inc rax
    jmp .Ldebug_name
.Ldebug_task:
    cmp rax, rsi
    je .Ldebug_next
    mov eax, 257
    mov rdi, r12
    mov edx, 0x90000
    xor r10d, r10d
    syscall
    cmp rax, -2
    je .Ldebug_next
    cmp rax, -3
    je .Ldebug_next
    test rax, rax
    js .Ldebug_close_bad
    mov rbx, rax
    mov eax, 257
    mov rdi, rbx
    lea rsi, [rsp + 16]
    mov edx, 0x80000
    xor r10d, r10d
    syscall
    mov r15, rax
    mov eax, 3
    mov rdi, rbx
    syscall
    cmp r15, -2
    je .Ldebug_next
    cmp r15, -3
    je .Ldebug_next
    test r15, r15
    js .Ldebug_close_bad
    xor ebx, ebx
.Ldebug_read:
    mov eax, 0
    mov rdi, r15
    lea rsi, [rsp + rbx + 4160]
    mov edx, 4096
    sub rdx, rbx
    syscall
    cmp rax, -4
    je .Ldebug_read
    cmp rax, -3
    je .Ldebug_vanished
    cmp rax, -2
    je .Ldebug_vanished
    test rax, rax
    js .Ldebug_status_bad
    jz .Ldebug_status
    add rbx, rax
    cmp rbx, 4096
    jb .Ldebug_read
.Ldebug_status:
    mov eax, 3
    mov rdi, r15
    syscall
    lea rsi, [rsp + 4160]
    lea rdi, [rsi + rbx]
    mov r8, 0x6950726563617254
.Ldebug_find:
    lea rax, [rsi + 10]
    cmp rax, rdi
    ja .Ldebug_close_bad
    cmp [rsi], r8
    jne .Ldebug_find_next
    cmp word ptr [rsi + 8], 0x3a64
    jne .Ldebug_find_next
    add rsi, 10
.Ldebug_space:
    cmp rsi, rdi
    jae .Ldebug_close_bad
    mov al, [rsi]
    inc rsi
    cmp al, ' '
    je .Ldebug_space
    cmp al, 9
    je .Ldebug_space
    cmp al, '0'
    jne .Ldebug_close_bad
    cmp rsi, rdi
    jae .Ldebug_close_bad
    cmp byte ptr [rsi], 10
    jne .Ldebug_close_bad
    jmp .Ldebug_next
.Ldebug_find_next:
    inc rsi
    jmp .Ldebug_find
.Ldebug_next:
    mov r13, rbp
    cmp r13, r14
    jb .Ldebug_entry
    jmp .Ldebug_directory
.Ldebug_vanished:
    mov eax, 3
    mov rdi, r15
    syscall
    jmp .Ldebug_next
.Ldebug_status_bad:
    mov eax, 3
    mov rdi, r15
    syscall
.Ldebug_close_bad:
    mov eax, 3
    mov rdi, r12
    syscall
.Ldebug_bad:
    xor r15d, r15d
    jmp .Ldebug_done
.Ldebug_timing:
    mov eax, 3
    mov rdi, r12
    syscall
    mov r9, -1
    mov r10d, 8
.Ldebug_trial:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r8, rax
    xor ecx, ecx
    xor r11d, r11d
.Ldebug_work:
    add r11, rcx
    inc ecx
    cmp ecx, 64
    jb .Ldebug_work
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r8
    cmp rax, r9
    cmovb r9, rax
    dec r10d
    jnz .Ldebug_trial
    mov eax, 25000
    shl eax, 1
    cmp r9, rax
    seta al
    xor al, 1
    movzx r15d, al
.Ldebug_done:
    mov rdi, rsp
    xor eax, eax
    mov ecx, 1041
    rep stosq
    mov eax, r15d
    add rsp, 8328
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

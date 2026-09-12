bn_addmod:
    mov r8, rdi
    mov r9, rsi
    mov ecx, 32
    clc
.Lbn_add:
    mov rax, [r9]
    adc [r8], rax
    lea r8, [r8 + 8]
    lea r9, [r9 + 8]
    dec ecx
    jnz .Lbn_add
    jc .Lbn_subtract
    mov ecx, 31
.Lbn_compare:
    mov rax, [rdi + rcx * 8]
    cmp rax, [rdx + rcx * 8]
    ja .Lbn_subtract
    jb .Lbn_add_done
    dec ecx
    jns .Lbn_compare
.Lbn_subtract:
    mov r8, rdi
    mov r9, rdx
    mov ecx, 32
    clc
.Lbn_sub:
    mov rax, [r9]
    sbb [r8], rax
    lea r8, [r8 + 8]
    lea r9, [r9 + 8]
    dec ecx
    jnz .Lbn_sub
.Lbn_add_done:
    ret

bn_mulmod:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 512
    mov rbx, rdi
    mov r12, rdx
    mov r13, rcx
    mov rbp, rsp
    lea rdi, [rsp + 256]
    mov ecx, 32
    rep movsq
    mov rdi, rsp
    xor eax, eax
    mov ecx, 32
    rep stosq
    xor r14d, r14d
.Lbn_mul_bit:
    mov eax, r14d
    shr eax, 6
    mov rax, [r12 + rax * 8]
    bt rax, r14
    jnc .Lbn_mul_double
    mov rdi, rbp
    lea rsi, [rbp + 256]
    mov rdx, r13
    call bn_addmod
.Lbn_mul_double:
    inc r14d
    cmp r14d, 2048
    je .Lbn_mul_done
    lea rdi, [rbp + 256]
    mov rsi, rdi
    mov rdx, r13
    call bn_addmod
    jmp .Lbn_mul_bit
.Lbn_mul_done:
    mov rdi, rbx
    mov rsi, rbp
    mov ecx, 32
    rep movsq
    mov rdi, rbp
    xor eax, eax
    mov ecx, 64
    rep stosq
    add rsp, 512
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

rsa_verify:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 1288
    mov r12, rdi
    mov r13, rsi
    mov r15, rdx
    mov rbx, rsp
    mov rdi, rsp
    xor eax, eax
    mov ecx, 161
    rep stosq
    mov r14, [r12 + 256]
    cmp r14, 3
    jb .Lrsa_bad
    test r14b, 1
    jz .Lrsa_bad
    mov eax, 0xffffffff
    cmp r14, rax
    ja .Lrsa_bad
    test byte ptr [r12], 0x80
    jz .Lrsa_bad
    test byte ptr [r12 + 255], 1
    jz .Lrsa_bad
    xor ecx, ecx
.Lrsa_input:
    mov eax, 248
    sub eax, ecx
    mov rdx, [r12 + rax]
    bswap rdx
    mov [rbx + rcx], rdx
    mov rdx, [r13 + rax]
    bswap rdx
    mov [rbx + rcx + 256], rdx
    add ecx, 8
    cmp ecx, 256
    jb .Lrsa_input
    mov ecx, 31
.Lrsa_range:
    mov rax, [rbx + rcx * 8 + 256]
    cmp rax, [rbx + rcx * 8]
    jb .Lrsa_power
    ja .Lrsa_bad
    dec ecx
    jns .Lrsa_range
    jmp .Lrsa_bad
.Lrsa_power:
    mov qword ptr [rbx + 512], 1
    bsr ebp, r14d
.Lrsa_power_bit:
    lea rdi, [rbx + 512]
    mov rsi, rdi
    mov rdx, rdi
    mov rcx, rbx
    call bn_mulmod
    bt r14d, ebp
    jnc .Lrsa_next
    lea rdi, [rbx + 512]
    mov rsi, rdi
    lea rdx, [rbx + 256]
    mov rcx, rbx
    call bn_mulmod
.Lrsa_next:
    dec ebp
    jns .Lrsa_power_bit
    xor ecx, ecx
.Lrsa_output:
    mov rax, [rbx + rcx + 512]
    bswap rax
    mov edx, 248
    sub edx, ecx
    mov [rbx + rdx + 1024], rax
    add ecx, 8
    cmp ecx, 256
    jb .Lrsa_output
    mov byte ptr [rbx + 769], 1
    lea rdi, [rbx + 770]
    mov al, 0xff
    mov ecx, 202
    rep stosb
    lea rdi, [rbx + 973]
    lea rsi, [rip + digest_info]
    mov ecx, 19
    rep movsb
    mov rsi, r15
    mov ecx, 32
    rep movsb
    lea rsi, [rbx + 768]
    lea rdi, [rbx + 1024]
    mov ecx, 256
    repe cmpsb
    sete r12b
    jmp .Lrsa_done
.Lrsa_bad:
    xor r12d, r12d
.Lrsa_done:
    mov rdi, rbx
    xor eax, eax
    mov ecx, 161
    rep stosq
    movzx eax, r12b
    add rsp, 1288
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

digest_info:
    .byte 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86
    .byte 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05
    .byte 0x00, 0x04, 0x20

sha_init:
    lea rsi, [rip + sha_initial]
    mov ecx, 8
    rep movsd
    xor eax, eax
    mov ecx, 10
    rep stosq
    ret

sha_update:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    add [rbx + 104], rdx
.Lsha_update_loop:
    test r13, r13
    jz .Lsha_update_done
    mov rax, [rbx + 96]
    test rax, rax
    jnz .Lsha_buffer
    cmp r13, 64
    jb .Lsha_buffer
    mov rdi, rbx
    mov rsi, r12
    call sha_compress
    add r12, 64
    sub r13, 64
    jmp .Lsha_update_loop
.Lsha_buffer:
    mov ecx, 64
    sub rcx, rax
    cmp rcx, r13
    cmova rcx, r13
    sub r13, rcx
    add [rbx + 96], rcx
    lea rdi, [rbx + rax + 32]
    mov rsi, r12
    add r12, rcx
    rep movsb
    cmp qword ptr [rbx + 96], 64
    jne .Lsha_update_loop
    mov rdi, rbx
    lea rsi, [rbx + 32]
    call sha_compress
    mov qword ptr [rbx + 96], 0
    jmp .Lsha_update_loop
.Lsha_update_done:
    pop r13
    pop r12
    pop rbx
    ret

sha_final:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, [rbx + 104]
    shl r13, 3
    mov rcx, [rbx + 96]
    mov byte ptr [rbx + rcx + 32], 0x80
    inc rcx
    lea rdi, [rbx + rcx + 32]
    mov edx, 64
    sub rdx, rcx
    cmp rcx, 56
    pushfq
    mov rcx, rdx
    xor eax, eax
    rep stosb
    popfq
    jbe .Lsha_final_last
    mov rdi, rbx
    lea rsi, [rbx + 32]
    call sha_compress
    lea rdi, [rbx + 32]
    xor eax, eax
    mov ecx, 8
    rep stosq
.Lsha_final_last:
    bswap r13
    mov [rbx + 88], r13
    mov rdi, rbx
    lea rsi, [rbx + 32]
    call sha_compress
    xor ecx, ecx
.Lsha_output:
    mov eax, [rbx + rcx * 4]
    bswap eax
    mov [r12 + rcx * 4], eax
    inc ecx
    cmp ecx, 8
    jb .Lsha_output
    mov rdi, rbx
    xor eax, eax
    mov ecx, 14
    rep stosq
    pop r13
    pop r12
    pop rbx
    ret

sha256:
    push rbx
    push r12
    push r13
    sub rsp, 112
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov rdi, rsp
    call sha_init
    mov rdi, rsp
    mov rsi, rbx
    mov rdx, r12
    call sha_update
    mov rdi, rsp
    mov rsi, r13
    call sha_final
    add rsp, 112
    pop r13
    pop r12
    pop rbx
    ret

sha_compress:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 264
    mov [rsp + 256], rdi
    xor ecx, ecx
.Lsha_load:
    mov eax, [rsi + rcx * 4]
    bswap eax
    mov [rsp + rcx * 4], eax
    inc ecx
    cmp ecx, 16
    jb .Lsha_load
.Lsha_expand:
    mov eax, [rsp + rcx * 4 - 60]
    mov ebx, eax
    mov edx, eax
    ror eax, 7
    ror ebx, 18
    shr edx, 3
    xor eax, ebx
    xor eax, edx
    mov ebx, [rsp + rcx * 4 - 8]
    mov edx, ebx
    mov esi, ebx
    ror ebx, 17
    ror edx, 19
    shr esi, 10
    xor ebx, edx
    xor ebx, esi
    add eax, ebx
    add eax, [rsp + rcx * 4 - 64]
    add eax, [rsp + rcx * 4 - 28]
    mov [rsp + rcx * 4], eax
    inc ecx
    cmp ecx, 64
    jb .Lsha_expand
    mov r8d, [rdi]
    mov r9d, [rdi + 4]
    mov r10d, [rdi + 8]
    mov r11d, [rdi + 12]
    mov r12d, [rdi + 16]
    mov r13d, [rdi + 20]
    mov r14d, [rdi + 24]
    mov r15d, [rdi + 28]
    lea rbp, [rip + sha_constants]
    xor ecx, ecx
.Lsha_round:
    mov eax, r12d
    mov ebx, r12d
    mov edx, r12d
    ror eax, 6
    ror ebx, 11
    ror edx, 25
    xor eax, ebx
    xor eax, edx
    mov esi, r13d
    xor esi, r14d
    and esi, r12d
    xor esi, r14d
    add eax, esi
    add eax, r15d
    add eax, [rbp + rcx * 4]
    add eax, [rsp + rcx * 4]
    mov ebx, r8d
    mov edi, r8d
    mov esi, r8d
    ror ebx, 2
    ror edi, 13
    ror esi, 22
    xor ebx, edi
    xor ebx, esi
    mov edi, r8d
    and edi, r9d
    mov esi, r8d
    or esi, r9d
    and esi, r10d
    or edi, esi
    add ebx, edi
    mov r15d, r14d
    mov r14d, r13d
    mov r13d, r12d
    lea r12d, [r11d + eax]
    mov r11d, r10d
    mov r10d, r9d
    mov r9d, r8d
    lea r8d, [eax + ebx]
    inc ecx
    cmp ecx, 64
    jb .Lsha_round
    mov rdi, [rsp + 256]
    add [rdi], r8d
    add [rdi + 4], r9d
    add [rdi + 8], r10d
    add [rdi + 12], r11d
    add [rdi + 16], r12d
    add [rdi + 20], r13d
    add [rdi + 24], r14d
    add [rdi + 28], r15d
    mov rdi, rsp
    xor eax, eax
    mov ecx, 33
    rep stosq
    add rsp, 264
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.balign 8
sha_initial:
    .long 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    .long 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
sha_constants:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

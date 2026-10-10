.equ TASK_PATH_OFFSET, 0
.equ STATUS_NAME_OFFSET, 16
.equ TRACER_FIELD_OFFSET, 24
.equ RUNTIME_STRINGS_SIZE, 40

decode_string:
    xor r8d, r8d
.Lstring_copy:
    mov al, [rsi + r8]
    xor al, [rdx + r8]
    mov [rdi + r8], al
    inc r8
    cmp r8, rcx
    jb .Lstring_copy
    ret

match_string:
    xor r8d, r8d
.Lstring_compare:
    mov al, [rsi + r8]
    xor al, [rdx + r8]
    cmp al, [rdi + r8]
    jne .Lstring_different
    inc r8
    cmp r8, rcx
    jb .Lstring_compare
    mov eax, 1
    ret
.Lstring_different:
    xor eax, eax
    ret

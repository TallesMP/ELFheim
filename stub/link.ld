ENTRY(image_start)
SECTIONS
{
    . = 0;
    .bootstrap : { *(.bootstrap) }
    . = ALIGN(4096);
    sealed_start = .;
    .sealed : { *(.sealed) }
    . = ALIGN(16);
    code_end = .;
    /DISCARD/ : { *(.note*) *(.eh_frame*) *(.data*) *(.bss*) }
}

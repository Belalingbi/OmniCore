ENTRY(kernel_main)

SECTIONS
{
    . = 0x100000;

    . = ALIGN(4096);
    __omni_text_start = .;
    .text : {
        *(.text*)
    }
    . = ALIGN(4096);
    __omni_text_end = .;

    __omni_data_start = .;
    .rodata : {
        *(.rodata*)
    }
    .data : {
        *(.data*)
    }
    .bss : {
        *(COMMON)
        *(.bss*)
    }
    . = ALIGN(4096);
    __omni_data_end = .;
}

/* guard_entry_amd64.S -- entry trampoline for the injected Vexor guard (PE/x64).

   The injector sets the PE's AddressOfEntryPoint to this trampoline (placed at
   offset 0 of the ".vexg" section). It is fully position-independent: it finds
   the section base via a RIP-relative lea, locates the VexorGuardConfig at
   base + VEXOR_GUARD_CFG_OFFSET, reads ImageBaseAddress from the PEB, runs the
   C guard, then jumps to image_base + original_oep_rva (the saved real entry).

   Windows x64 ABI: args in rcx/rdx; caller provides 32 bytes shadow space and
   keeps rsp 16-byte aligned at the call site.

   Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
 */
#include "vexor_guard.h"

    /* Dedicated section so the linker script can force it to blob offset 0,
       regardless of how the other objects' .text are ordered. */
    .section .ventry,"xr"
    .globl  vexor_guard_entry
    .def    vexor_guard_entry; .scl 2; .type 32; .endef
vexor_guard_entry:
    subq    $0x38, %rsp                               /* 32 shadow + 16 saves, 16-aligned */

    leaq    vexor_guard_entry(%rip), %rax             /* rax = section base (entry @ off 0) */
    movq    %rax, 0x20(%rsp)                          /* save section base                  */

    movq    %gs:0x60, %rcx                            /* rcx = PEB                          */
    movq    0x10(%rcx), %rcx                          /* rcx = PEB->ImageBaseAddress = arg1 */
    movq    %rcx, 0x28(%rsp)                          /* save image base                    */

    leaq    VEXOR_GUARD_CFG_OFFSET(%rax), %rdx        /* rdx = &config = arg2               */
    call    vexor_guard_run                           /* run(image_base, cfg); may not return */

    movq    0x20(%rsp), %rax                          /* section base                       */
    movq    0x28(%rsp), %rdx                          /* image base                         */
    movl    VEXOR_GUARD_CFG_OFFSET+VEXOR_CFG_OFF_ORIGINAL_OEP(%rax), %ecx /* original OEP rva */
    addq    %rcx, %rdx                                /* rdx = image_base + original_oep_rva */
    addq    $0x38, %rsp
    jmp     *%rdx                                     /* hand off to the real entry point    */

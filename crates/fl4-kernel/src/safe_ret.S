/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Zen 3/4 Safe RET. The two addresses below alias in the BTB. A direct
 * jump from the untraining address evicts a prediction at the safe RET
 * address. CALL then gives RET a speculative target that traps rather
 * than following the architectural return address.
 *
 * Adapted from Linux arch/x86/lib/retpoline.S (the Zen 3/4 alias thunks).
 */
.section .text.safe_ret.untrain, "ax", @progbits
.global fl4_untrain_ret
fl4_untrain_ret:
    .byte 0x66, 0x90
    lfence
    jmp fl4_safe_ret_thunk

.section .text.safe_ret.return, "ax", @progbits
.global fl4_safe_ret
fl4_safe_ret:
    leaq 8(%rsp), %rsp
.global fl4_safe_ret_insn
fl4_safe_ret_insn:
    ret
    int3

/* The byte after RET is both an INT3 and the displacement for JMP rel8
 * (-52). Boot changes only the opcode, from RET to JMP, on Safe RET CPUs.
 * Either value decodes correctly if an NMI arrives while APs are parked.
 * On Zen 1 boot first points the CALL at fl4_zen1_safe_ret. */
.global fl4_safe_ret_thunk
fl4_safe_ret_thunk:
    call fl4_safe_ret
    ud2
    .fill 50 - (. - fl4_safe_ret_thunk), 1, 0xcc

.global __x86_return_thunk
.type __x86_return_thunk, @function
__x86_return_thunk:
    ret
    int3
.size __x86_return_thunk, . - __x86_return_thunk

/*
 * Zen 1 Safe RET, for Retbleed and SRSO: Linux's srso_untrain_ret and
 * srso_safe_ret. Zen 1 lacks the BTB aliasing used above. Instead the
 * untraining is a MOVABS whose immediate is the return sequence itself:
 *
 *   fl4_zen1_untrain_ret:  movabs $0xccccc30824648d48, %rax
 *   fl4_zen1_safe_ret:       lea 8(%rsp), %rsp; ret; int3; int3
 *
 * Executing it evicts any prediction attached to the RET, which is then no
 * instruction boundary. The LEA must start a cache line. Clobbers RAX.
 */
.section .text.zen1_safe_ret, "ax", @progbits
.balign 64
fl4_zen1_safe_ret_pad:
    .fill 62, 1, 0xcc
.global fl4_zen1_untrain_ret
fl4_zen1_untrain_ret:
    .byte 0x48, 0xb8
.global fl4_zen1_safe_ret
fl4_zen1_safe_ret:
    leaq 8(%rsp), %rsp
.global fl4_zen1_safe_ret_insn
fl4_zen1_safe_ret_insn:
    ret
    int3
    int3
    /* End of the MOVABS. */
    lfence
    call fl4_zen1_safe_ret
    ud2

/* Complete an interrupted CALL/LEA/RET using the architectural stack.
 * Linux's handle_interrupted_saferet does the same repair. Once an
 * interrupt has run, returning to the RET could use a poisoned predictor.
 * The caller has saved the GPRs. Only a kernel CS can have been executing
 * the thunk. `safe_ret` is the sequence in use.
 */
.macro fl4_finish_interrupted_safe_ret frame=%rsp, safe_ret=fl4_safe_ret
    cmpw $0x10, 18*8(\frame)
    jne .Lsrso_done_\@
    movq 17*8(\frame), %rax
    leaq \safe_ret(%rip), %rdx
    cmpq %rdx, %rax
    je .Lsrso_before_lea_\@
    leaq \safe_ret\()_insn(%rip), %rdx
    cmpq %rdx, %rax
    jne .Lsrso_done_\@
    movq 20*8(\frame), %rax
    jmp .Lsrso_finish_\@
.Lsrso_before_lea_\@:
    movq 20*8(\frame), %rax
    addq $8, %rax
.Lsrso_finish_\@:
    lfence
    movq (%rax), %rdx
    movq %rdx, 17*8(\frame)
    addq $8, %rax
    movq %rax, 20*8(\frame)
.Lsrso_done_\@:
.endm

/* Indirect calls and jumps of Rust code (-Zretpoline-external-thunk) go
 * through this thunk with their target in R11. It starts as a plain
 * indirect jump: AutoIBRS (or Intel eIBRS) protects it. On CPUs whose
 * native entries run Safe RET without AutoIBRS (Zen 1, 3), boot changes its
 * first two bytes into a short jump to the retpoline below, as Linux's
 * retpolines do there (Spectre v2: Retpolines). The retpoline returns to
 * the target through the Safe RET thunk, whose CALL leaves a trapping
 * speculative target and whose RET is the aliased, untrained one that
 * fl4_finish_interrupted_safe_ret also recovers: Linux's RETPOLINE ends
 * in RET (the return thunk) the same way. PUSH keeps RFLAGS and leaves no
 * extra RSB entry. */
.section .text.retpoline, "ax", @progbits
.balign 16
.global __x86_indirect_thunk_r11
.type __x86_indirect_thunk_r11, @function
__x86_indirect_thunk_r11:
    jmp *%r11
    int3
.size __x86_indirect_thunk_r11, . - __x86_indirect_thunk_r11
.balign 16
.global fl4_retpoline_r11
fl4_retpoline_r11:
    pushq %r11
    jmp fl4_safe_ret_thunk
    int3

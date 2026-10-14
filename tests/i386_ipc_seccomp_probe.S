/*
 * Static i386 probe used by tests/engine.rs.
 *
 * It invokes ipc(SEMGET=2) three times: unversioned, with version 1, and
 * with the historical IPC_64 version value. Linux's ksys_ipc dispatches all
 * three through selector 2 after masking `call & 0xffff`.
 *
 * semget(IPC_PRIVATE, 0, 0) reaches the kernel and returns -EINVAL (exit 22).
 * A filter returning EACCES produces exit 13. Differing results or another
 * errno produce exit 2, so the test detects versioned-selector bypasses.
 */
.global _start
.text
_start:
    /* ipc(SEMGET, IPC_PRIVATE, 0, 0, NULL, 0) */
    movl $2, %ebx
    call .Lipc
    pushl %eax

    /* ipc((1 << 16) | SEMGET, ...) */
    movl $0x00010002, %ebx
    call .Lipc
    cmpl (%esp), %eax
    jne .Lunexpected

    /* ipc((IPC_64 << 16) | SEMGET, ...) */
    movl $0x01000002, %ebx
    call .Lipc
    cmpl (%esp), %eax
    jne .Lunexpected
    popl %ecx
    cmpl $-13, %eax
    je .Ldenied
    cmpl $-22, %eax
    je .Lallowed

.Lunexpected:
    movl $2, %ebx
    jmp .Lexit
.Ldenied:
    movl $13, %ebx
    jmp .Lexit
.Lallowed:
    movl $22, %ebx
.Lexit:
    movl $1, %eax
    int $0x80

.Lipc:
    xorl %ecx, %ecx
    xorl %edx, %edx
    xorl %esi, %esi
    xorl %edi, %edi
    xorl %ebp, %ebp
    movl $117, %eax
    int $0x80
    ret

.section .note.GNU-stack,"",@progbits

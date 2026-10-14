/*
 * Static i386 probe used by tests/engine.rs.
 *
 * It calls socketcall(SYS_SOCKET, ...) through int $0x80 (i386 syscall 102).
 * A selected i386 `socket` profile must return -EACCES, in which case it exits
 * 0. Without that filter the call does not return EACCES and it exits 2,
 * allowing the harness to prove legacy socketcall routing rather than merely
 * direct i386 syscall routing.
 */
.global _start
.text
_start:
    /* socketcall(SYS_SOCKET=1, [AF_UNIX=1, SOCK_STREAM=1, 0]) */
    subl $12, %esp
    movl $1, (%esp)
    movl $1, 4(%esp)
    movl $0, 8(%esp)
    movl $1, %ebx
    movl %esp, %ecx
    movl $102, %eax
    int $0x80
    cmpl $-13, %eax
    jne .Lnot_filtered
    xorl %ebx, %ebx
    movl $1, %eax
    int $0x80
.Lnot_filtered:
    movl $2, %ebx
    movl $1, %eax
    int $0x80

.section .note.GNU-stack,"",@progbits

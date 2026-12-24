// reth_jumpdest_scan(code: *const u8, len: usize, table: *mut u8)
//
// The JUMPDEST bitmap of `code[..len]` for the zkVM guest: bit `i & 7` of
// `table[i >> 3]` is set when byte `i` starts an instruction and is 0x5b.
// `table` holds ceil(len / 8) zeroed bytes, and `code[len..len + 33]` must be
// zero: the RawCode padding, which ends the walk.
//
// The span table gives 0 for the two opcodes the walk stops at, JUMPDEST and
// 0x00, so a cursor that reaches one of them stays on it.  Three opcodes are
// stepped over between two tests of the last span: 4 1/3 instructions per
// opcode against 6 with a JUMPDEST test and an end test for every opcode.
// After a JUMPDEST or a zero the walk tests the span of the next opcode alone,
// and it steps over a run of zeros in a loop of its own, so code made of the
// two opcodes costs no more than with a test for every opcode: 5 instructions
// for a zero in a run and 19 for a JUMPDEST in a run, where going back to
// three opcodes a test cost 19 and 27.
// A push at the end of the code carries the cursor at most to `len + 32`,
// which is a zero byte of the padding; a zero at or past `len` ends the walk.
	.section .rodata.reth_jumpdest_span,"a",@progbits
	.p2align	2
.Lreth_jumpdest_span:
	# bytes an opcode spans: n + 1 for PUSHn (0x60..0x7f), 0 for 0x00 and
	# JUMPDEST (0x5b), else 1
	.byte	0
	.fill	90, 1, 1
	.byte	0
	.fill	4, 1, 1
	.byte	2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17
	.byte	18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33
	.fill	128, 1, 1

	.text
	.globl	reth_jumpdest_scan
	.p2align	2
	.type	reth_jumpdest_scan,@function
	.set	nomicromips
	.set	nomips16
	.ent	reth_jumpdest_scan
reth_jumpdest_scan:
	.frame	$sp,0,$ra
	.set	noreorder
	.set	nomacro
	.set	noat
	beqz	$5, .Lreth_jumpdest_done
	addu	$9, $4, $5
	lui	$10, %hi(.Lreth_jumpdest_span)
	addiu	$10, $10, %lo(.Lreth_jumpdest_span)
	move	$12, $4
	lbu	$13, 0($12)
.Lreth_jumpdest_loop:
	# $12 cursor, $13 the opcode under it, $14 its span, $9 end
	addu	$14, $10, $13
	lbu	$14, 0($14)
	addu	$12, $12, $14
	lbu	$13, 0($12)
	addu	$14, $10, $13
	lbu	$14, 0($14)
	addu	$12, $12, $14
	lbu	$13, 0($12)
.Lreth_jumpdest_last:
	addu	$14, $10, $13
	lbu	$14, 0($14)
	addu	$12, $12, $14
	bnez	$14, .Lreth_jumpdest_loop
	lbu	$13, 0($12)
	# the cursor is on a 0x00 or on a JUMPDEST
	beqz	$13, .Lreth_jumpdest_zero
	sltu	$1, $12, $9
	subu	$14, $12, $4
	srl	$15, $14, 3
	addu	$15, $6, $15
	lbu	$24, 0($15)
	andi	$14, $14, 7
	addiu	$25, $zero, 1
	sllv	$25, $25, $14
	or	$24, $24, $25
	sb	$24, 0($15)
	addiu	$12, $12, 1
	b	.Lreth_jumpdest_last
	lbu	$13, 0($12)
.Lreth_jumpdest_zero:
	# $1 is set when the zero is inside the code
	beqz	$1, .Lreth_jumpdest_done
	addiu	$12, $12, 1
.Lreth_jumpdest_zeros:
	# the cursor is after a zero inside the code, so at most at `len`
	lbu	$13, 0($12)
	bnez	$13, .Lreth_jumpdest_last
	sltu	$1, $12, $9
	bnez	$1, .Lreth_jumpdest_zeros
	addiu	$12, $12, 1
.Lreth_jumpdest_done:
	jr	$ra
	nop
	.set	at
	.set	macro
	.set	reorder
	.end	reth_jumpdest_scan
	.size	reth_jumpdest_scan, .-reth_jumpdest_scan

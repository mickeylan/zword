# DOS / 8086 decode coverage

## Authority and scope

The encoding reference is the local Ghidra checkout:
`Ghidra/Processors/x86/data/languages/ia.sinc` and `lockable.sinc`, with
`x86-16-real.pspec` for segment translation. Production decoding and MASM
formatting reuse iced-x86; zword does not implement another opcode decoder.

Ghidra's real-mode language spans multiple CPU generations. Decoding every
opcode byte in that language is **not** proof of historical 8086 membership,
and decoding instructions is **not** proof that semantic lifting, function
discovery, or DOS services are complete.

## Automated matrix

Run:

```text
cargo test --locked --lib x86_16_coverage
cargo test --locked --lib x86_16::tests
```

`src/x86_16_coverage.rs` groups expectations by encoding family:

| Family | Checks |
| --- | --- |
| ADD/OR/ADC/SBB/AND/SUB/XOR/CMP | Directions, byte/word, accumulator/immediate, group immediates, memory/register text |
| MOV | Register, memory, moffs, immediate, segment loads/stores, including CS destination |
| PUSH/POP, PUSHF/POPF | Register, segment, and memory forms |
| CALL/JMP, Jcc, LOOP/JCXZ, RET/RETF/IRET | Display, decode flow category, near/far and relative targets |
| ROL/ROR/RCL/RCR/SHL/SHR/SAL/SAR | All group fields with one and CL counts; immediate-count extensions separately |
| TEST/NOT/NEG/MUL/IMUL/DIV/IDIV | Group-field validity and mnemonic; representative TEST display |
| INC/DEC/XCHG/LEA/LDS/LES | Register forms and representative memory forms |
| CBW/CWD, decimal adjust, XLAT, flag control | Representative encoding, length, display and flow |
| MOVS/CMPS/STOS/LODS/SCAS | Byte/word forms, REP/REPE/REPNE display and retained prefix flags |
| IN/OUT, INT/INTO, WAIT/HLT | Operand/display and decoder flow categories |
| D8–DF coprocessor escapes | Representative memory/register decodes; no x87 semantic expansion |

Additional orthogonal checks:

- **51,200 encodings**: 40 primary ALU/TEST/XCHG/MOV opcodes × all 256
  ModRM bytes × no override / ES / CS / SS / DS. Checks complete length,
  register/memory operand categories, default/overridden segments, and
  positive/negative displacement cases.
- All 16-bit effective-address forms, including `mod00/rm6` direct disp16
  rather than `[BP]`.
- Group register-field validity, including invalid register encodings of far
  indirect CALL/JMP. FS/GS and later group opcodes are language-extension
  checks, not base-8086 evidence.
- A 256-opcode smoke test with completing bytes. This checks decoder wiring,
  **not** all encodings or reserved-form validity.
- Continuous MOV-CS decoding followed by NOP/RET, plus truncated and overlong
  prefix inputs.

This is instruction-family coverage plus selected exhaustive encoding
products, not a claim that every combination of every instruction/prefix has
been exhaustively compared with a running Ghidra decoder. MASM spelling may
normalize aliases/default operands (for example `AAM 0Ah` displays as `aam`).
Assertions separate those formatting conventions from opcode semantics.

## Decoder correction

Ghidra `ia.sinc:4017-4018` accepts `MOV Sreg,r/m16`; the attached Sreg list at
`:694` includes CS. iced rejects CS destinations. `src/x86_16.rs` therefore
retries only that rejected form using a valid segment-field encoding, then
restores CS in the decoded operand. Addressing and instruction length still
come from iced. Both CFG decoding and semantic lifting use the shared
fallback. A CS write may still be explicitly Opaque at the semantic layer.
The retry is bounded to 15 bytes and rejects incomplete/overlong forms.

## Upstream integration identities

The local pre-integration DOS identities collided with published upstream
0.2.1/0.2.2 identities. Integration keeps upstream identities unchanged and maps
local DOS schema 61–104 to 62–105, profile 83–126 to 86–129, and sweep
v126–v136 to v1000–v1010. The intermediate local v138–v148 keys also collide
with upstream 0.2.2 and are not retained as DOS keys. Symbolic stage ordering
is unchanged. Historical
schema/profile numbers in development comments describe the pre-integration
stages; the named constants are authoritative. Stored artifacts using the old
local-only numeric identities are not automatically migrated and must not be
silently interpreted using the colliding upstream definitions. The complete
pre-integration source is retained in the local Git stash backup.

## Explicit boundaries

- **POP CS (`0F`) remains a discrepancy with a literal historical-8086
  completeness requirement.** Local Ghidra has no standalone POP-CS rule;
  `0F` begins later two-byte instructions. zword follows Ghidra rather than
  silently redefining that byte. A bare `0F` stays invalid, and this is tested.
- HLT is `FlowControl::Next` in iced; the versioned DOS analyzer separately
  follows Ghidra's `goto inst_start`. Decode-flow tests do not replace CFG
  semantics.
- INT classification does not establish that a DOS service returns. In
  particular, AH-specific termination and registered-handler discovery are
  not proved by this matrix.
- No new IR/profile/sweep identity is introduced by this matrix. The MOV-CS
  decoder correction can make previously invalid bytes recognizable; this
  report does not claim byte-identical replay of historical decoder output.
- Real-corpus candidate graphs can overlap or include data. Opaque counts
  measure lifting in those graphs, not whole-binary decode coverage.

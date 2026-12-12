"""Decode bounded instruction windows retained from original JVM class files."""
from __future__ import annotations

import base64
import sys
import threading
from collections import OrderedDict

MAX_CACHED_CONTEXT_BYTES = 32 * 1024 * 1024
_CACHE = OrderedDict()
_CACHE_BYTES = 0
_CACHE_LOCK = threading.Lock()

# JVM opcodes 0..201. ASM normalizes compact load/store and wide encodings.
_NAMES = """NOP ACONST_NULL ICONST_M1 ICONST_0 ICONST_1 ICONST_2 ICONST_3 ICONST_4 ICONST_5
LCONST_0 LCONST_1 FCONST_0 FCONST_1 FCONST_2 DCONST_0 DCONST_1 BIPUSH SIPUSH LDC LDC_W LDC2_W
ILOAD LLOAD FLOAD DLOAD ALOAD ILOAD_0 ILOAD_1 ILOAD_2 ILOAD_3 LLOAD_0 LLOAD_1 LLOAD_2 LLOAD_3
FLOAD_0 FLOAD_1 FLOAD_2 FLOAD_3 DLOAD_0 DLOAD_1 DLOAD_2 DLOAD_3 ALOAD_0 ALOAD_1 ALOAD_2 ALOAD_3
IALOAD LALOAD FALOAD DALOAD AALOAD BALOAD CALOAD SALOAD ISTORE LSTORE FSTORE DSTORE ASTORE
ISTORE_0 ISTORE_1 ISTORE_2 ISTORE_3 LSTORE_0 LSTORE_1 LSTORE_2 LSTORE_3 FSTORE_0 FSTORE_1 FSTORE_2 FSTORE_3
DSTORE_0 DSTORE_1 DSTORE_2 DSTORE_3 ASTORE_0 ASTORE_1 ASTORE_2 ASTORE_3 IASTORE LASTORE FASTORE DASTORE
AASTORE BASTORE CASTORE SASTORE POP POP2 DUP DUP_X1 DUP_X2 DUP2 DUP2_X1 DUP2_X2 SWAP
IADD LADD FADD DADD ISUB LSUB FSUB DSUB IMUL LMUL FMUL DMUL IDIV LDIV FDIV DDIV IREM LREM FREM DREM
INEG LNEG FNEG DNEG ISHL LSHL ISHR LSHR IUSHR LUSHR IAND LAND IOR LOR IXOR LXOR IINC
I2L I2F I2D L2I L2F L2D F2I F2L F2D D2I D2L D2F I2B I2C I2S LCMP FCMPL FCMPG DCMPL DCMPG
IFEQ IFNE IFLT IFGE IFGT IFLE IF_ICMPEQ IF_ICMPNE IF_ICMPLT IF_ICMPGE IF_ICMPGT IF_ICMPLE IF_ACMPEQ IF_ACMPNE
GOTO JSR RET TABLESWITCH LOOKUPSWITCH IRETURN LRETURN FRETURN DRETURN ARETURN RETURN
GETSTATIC PUTSTATIC GETFIELD PUTFIELD INVOKEVIRTUAL INVOKESPECIAL INVOKESTATIC INVOKEINTERFACE INVOKEDYNAMIC
NEW NEWARRAY ANEWARRAY ARRAYLENGTH ATHROW CHECKCAST INSTANCEOF MONITORENTER MONITOREXIT WIDE MULTIANEWARRAY
IFNULL IFNONNULL GOTO_W JSR_W""".split()


def decode(raw: str, instruction: int, opcode: int) -> list[dict]:
    """Read a straight bytecode window, not a symbolic stack/dataflow proof."""
    global _CACHE_BYTES
    key = (raw, instruction, opcode)
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is not None:
            _CACHE.move_to_end(key)
    if cached is None:
        rows = _decode(raw, instruction, opcode)
        # Include the retained key, tuples, integers and operand strings in the
        # bound. Results contain only immutable values; every caller receives
        # fresh dictionaries, so editing an inventory cannot alter the cache.
        weight = (sys.getsizeof(key) + sum(sys.getsizeof(value) for value in key)
                  + sys.getsizeof(rows) + sum(sys.getsizeof(row)
                    + sum(sys.getsizeof(value) for value in row) for row in rows)
                  + sys.getsizeof((rows, 0)) + sys.getsizeof(0))
        cached = (rows, weight)
        if weight <= MAX_CACHED_CONTEXT_BYTES:
            with _CACHE_LOCK:
                if key in _CACHE:
                    cached = _CACHE[key]
                    _CACHE.move_to_end(key)
                else:
                    _CACHE[key] = cached
                    _CACHE_BYTES += weight
                    while _CACHE and _CACHE_BYTES + sys.getsizeof(_CACHE) > MAX_CACHED_CONTEXT_BYTES:
                        _, removed = _CACHE.popitem(last=False)
                        _CACHE_BYTES -= removed[1]
                    if not _CACHE:
                        _CACHE.clear()
    return [{"instruction": index, "opcode": _NAMES[code], **({"operand": operand} if operand else {})}
            for index, code, operand in cached[0]]


def _decode(raw: str, instruction: int, opcode: int) -> tuple:
    result = []
    for line in raw.splitlines():
        fields = line.split("\t")
        if len(fields) != 3 or not all(value.isdecimal() for value in fields[:2]):
            raise ValueError("invalid JVM instruction context")
        index, code = map(int, fields[:2])
        operand = base64.b64decode(fields[2], validate=True).decode("utf-8")
        if (code >= len(_NAMES) or len(operand) > 1024 or "\0" in operand
                or result and index != result[-1][0] + 1):
            raise ValueError("invalid JVM instruction context operand")
        result.append((index, code, operand))
    if (not 1 <= len(result) <= 7 or result[-1][0] != instruction or result[-1][1] != opcode):
        raise ValueError("JVM instruction context does not end at its branch")
    return tuple(result)

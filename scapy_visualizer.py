#!/usr/bin/env python3
"""
Scapy Protocol Visualiser
Parses a directory of scapy protocol .py files and generates a
self-contained HTML visualiser with:
  - Interactive enum/flag popups (values shown in hex)
  - Dynamic sub-layer injection from bind_layers AND guess_payload_class
  - Nested sidebar tree built from the combined binding hierarchy
"""

import ast
import os
import sys
import json
import argparse
from collections import defaultdict
from pathlib import Path
from typing import Any


# ──────────────────────────────────────────────────────────────────────────────
# Constants
# ──────────────────────────────────────────────────────────────────────────────

ENUM_FIELD_TYPES = {
    "ByteEnumField", "XByteEnumField", "ByteEnumKeysField",
    "ShortEnumField", "LEShortEnumField", "XShortEnumField", "XLEShortEnumField", "ShortEnumKeysField",
    "IntEnumField", "SignedIntEnumField", "LEIntEnumField", "XIntEnumField", "XLEIntEnumField", "IntEnumKeysField",
    "LongEnumField", "LELongEnumField",
    "LE3BytesEnumField", "XLE3BytesEnumField",
    "BitEnumField", "BitLenEnumField",
    "EnumField", "CharEnumField",
}
FLAGS_FIELD_TYPES = {"FlagsField", "MultiFlagsField"}
FIELD_SIZES = {
    # 1-byte
    "ByteField": 1, "XByteField": 1, "OByteField": 1, "SignedByteField": 1,
    "ByteEnumField": 1, "XByteEnumField": 1, "ByteEnumKeysField": 1, "YesNoByteField": 1,
    "ScalingField": 1,
    # 2-byte
    "ShortField": 2, "SignedShortField": 2, "LEShortField": 2, "LESignedShortField": 2,
    "XShortField": 2, "XLEShortField": 2,
    "ShortEnumField": 2, "LEShortEnumField": 2, "XShortEnumField": 2,
    "XLEShortEnumField": 2, "ShortEnumKeysField": 2,
    "LenField": None,  # default fmt="H" (2B) but can be overridden — resolved in extract_field_info
    # 3-byte
    "ThreeBytesField": 3, "X3BytesField": 3,
    "LEThreeBytesField": 3, "XLE3BytesField": 3,
    "FieldThreeBytesLenField": 3,
    "LE3BytesEnumField": 3, "XLE3BytesEnumField": 3,
    # 4-byte
    "IntField": 4, "SignedIntField": 4, "LEIntField": 4, "LESignedIntField": 4,
    "XIntField": 4, "XLEIntField": 4,
    "IntEnumField": 4, "SignedIntEnumField": 4, "LEIntEnumField": 4,
    "XLEIntEnumField": 4, "IntEnumKeysField": 4,
    "IPField": 4, "UTCTimeField": 4, "IEEEFloatField": 4,
    # 6-byte
    "MACField": 6, "LEMACField": 6,
    # 8-byte
    "LongField": 8, "SignedLongField": 8, "LELongField": 8, "LESignedLongField": 8,
    "XLongField": 8, "XLELongField": 8,
    "LongEnumField": 8, "LELongEnumField": 8, "IEEEDoubleField": 8,
    # 16-byte
    "UUIDField": 16, "IP6Field": 16,
    # FieldLenField: size comes from fmt kwarg (default "H"=2 / "<H"=2)
    "FieldLenField": None, "LEFieldLenField": None,
    # variable / context-dependent
    "StrField": None, "StrLenField": None, "XStrLenField": None, "XLEStrLenField": None,
    "StrLenFieldUtf16": None, "StrLenEnumField": None, "BoundStrLenField": None,
    "StrFixedLenField": None, "XStrFixedLenField": None,
    "StrNullField": None, "StrNullFieldUtf16": None, "StrStopField": None,
    "PacketField": None, "PacketLenField": None, "PacketListField": None,
    "FieldListField": None, "ConditionalField": None,
    "MultipleTypeField": None, "ReversePadField": None, "PadField": None,
    # BitField: size is 3rd positional arg (bits) — handled in extract_field_info
    "BitField": None, "XBitField": None, "BitLenField": None,
    "BitFieldLenField": None, "BitEnumField": None, "BitLenEnumField": None,
    "FlagsField": None, "MultiFlagsField": None,
    # NBytesField: size = sz arg
    "NBytesField": None, "XNBytesField": None,
}
FMT_SIZES = {
    # bare format chars (e.g. "B", "H", "I")
    "B": 8, "b": 8, "H": 16, "h": 16,
    "I": 32, "i": 32, "L": 32, "l": 32,
    "Q": 64, "q": 64,
    # prefixed variants (<, >, !)
    "<B": 8, ">B": 8, "!B": 8,
    "<H": 16, ">H": 16, "!H": 16,
    "<I": 32, ">I": 32, "!I": 32,
    "<h": 16, "<i": 32,
    "<Q": 64, ">Q": 64, "!Q": 64, "<q": 64,
}

# Name-fragment → byte size, checked in order (longest/most-specific first).
# Used to infer sizes for unknown field types whose class name encodes their width.
_NAME_SIZE_FRAGMENTS = [
    ("ThreeBytes", 3),
    ("Long", 8), ("Int", 4), ("Short", 2), ("Byte", 1),
]


# ──────────────────────────────────────────────────────────────────────────────
# Generic AST helpers
# ──────────────────────────────────────────────────────────────────────────────

def _eval_map_range(call_node) -> list | None:
    """Evaluate map(lambda x: fmt % x, range(start, stop, step)) → list of strings.
    Returns None if the pattern doesn't match."""
    try:
        func = call_node.func
        fname = func.id if isinstance(func, ast.Name) else None
        if fname != "map" or len(call_node.args) != 2:
            return None
        lam, rng = call_node.args
        # Lambda must be: lambda x: <str> % x  or  lambda x: <str>.format(x) etc.
        if not isinstance(lam, ast.Lambda) or len(lam.args.args) != 1:
            return None
        body = lam.body
        # Pattern: fmt_str % x
        if not (isinstance(body, ast.BinOp) and isinstance(body.op, ast.Mod)):
            return None
        fmt = ast_to_value(body.left)
        if not isinstance(fmt, str):
            return None
        # range(...) call
        rng_func = rng.func if isinstance(rng, ast.Call) else None
        rng_name = rng_func.id if isinstance(rng_func, ast.Name) else None
        if rng_name != "range":
            return None
        rng_args = [ast_to_value(a) for a in rng.args]
        items = list(range(*rng_args))
        return [fmt % x for x in items]
    except Exception:
        return None


def ast_to_value(node) -> Any:
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Dict):
        d = {}
        for k, v in zip(node.keys, node.values):
            try:
                d[ast_to_value(k)] = ast_to_value(v)
            except Exception:
                pass
        return d
    if isinstance(node, (ast.List, ast.Tuple)):
        return [ast_to_value(e) for e in node.elts]
    if isinstance(node, ast.Name):
        return f"<{node.id}>"
    if isinstance(node, ast.Attribute):
        return f"<{node.attr}>"
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        v = ast_to_value(node.operand)
        if isinstance(v, (int, float)):
            return -v
    if isinstance(node, ast.BinOp):
        try:
            l, r = ast_to_value(node.left), ast_to_value(node.right)
            if isinstance(node.op, ast.Add):
                # If right side didn't resolve to a list, try map(lambda, range(...)) pattern
                if not isinstance(r, list) and isinstance(node.right, ast.Call):
                    r_map = _eval_map_range(node.right)
                    if r_map is not None:
                        r = r_map
                if isinstance(l, list) and isinstance(r, list):
                    return l + r
                if isinstance(l, list):
                    return l  # partial: keep the literal part
                return l + r
            if isinstance(node.op, ast.Sub):  return l - r
            if isinstance(node.op, ast.Mult): return l * r
        except Exception:
            # If left is a list, return it partially rather than nothing
            try:
                l = ast_to_value(node.left)
                if isinstance(l, list) and isinstance(node.op, ast.Add):
                    return l
            except Exception:
                pass
    if isinstance(node, ast.Call):
        func = node.func
        name = (func.id if isinstance(func, ast.Name) else
                func.attr if isinstance(func, ast.Attribute) else "?")
        return {
            "__call__": name,
            "__args__": [ast_to_value(a) for a in node.args],
            "__kwargs__": {kw.arg: ast_to_value(kw.value) for kw in node.keywords},
        }
    return None


def get_subscript_slice(node):
    """Parse OtherClass.fields_desc[N] or [A:B:S]. Returns (class, start, stop, step) or None."""
    value = node.value
    if not (isinstance(value, ast.Attribute) and value.attr == "fields_desc"):
        return None
    if not isinstance(value.value, ast.Name):
        return None
    class_name = value.value.id
    sl = node.slice
    if isinstance(sl, ast.Constant) and isinstance(sl.value, int):
        idx = sl.value
        return (class_name, idx, idx + 1 if idx >= 0 else None, 1)
    if hasattr(ast, "Index") and isinstance(sl, ast.Index):
        inner = sl.value  # type: ignore
        if isinstance(inner, ast.Constant) and isinstance(inner.value, int):
            idx = inner.value
            return (class_name, idx, idx + 1 if idx >= 0 else None, 1)
    if isinstance(sl, ast.Slice):
        start = ast_to_value(sl.lower) if sl.lower else None
        stop  = ast_to_value(sl.upper) if sl.upper else None
        step  = ast_to_value(sl.step)  if sl.step  else 1
        return (class_name, start, stop, step)
    return None


def flatten_fields_list_node(node) -> list:
    """Flatten a fields_desc AST value into a list of raw element nodes."""
    if node is None:
        return []
    if isinstance(node, (ast.List, ast.Tuple)):
        result = []
        for elt in node.elts:
            result.extend(flatten_fields_list_node(elt))
        return result
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return flatten_fields_list_node(node.left) + flatten_fields_list_node(node.right)
    if isinstance(node, ast.Subscript):
        return [node]
    if isinstance(node, ast.Call):
        return [node]
    if isinstance(node, ast.Name):
        return [node]
    return []


# ──────────────────────────────────────────────────────────────────────────────
# guess_payload_class extractor
# ──────────────────────────────────────────────────────────────────────────────

def _self_attr(node) -> str | None:
    """self.Foo → 'Foo',  self.Foo.Bar → 'Foo.Bar'"""
    if not isinstance(node, ast.Attribute):
        return None
    if isinstance(node.value, ast.Name) and node.value.id == "self":
        return node.attr
    inner = _self_attr(node.value)
    return f"{inner}.{node.attr}" if inner else None


def _conditions_from_test(test) -> list[dict]:
    """
    Recursively extract condition dicts from a boolean test expression.
    Each dict has: field, op ('==' | 'truthy'), value, negated (bool).
    """
    if test is None:
        return []
    # AND — collect from all operands
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        out = []
        for v in test.values:
            out.extend(_conditions_from_test(v))
        return out
    # NOT
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = _conditions_from_test(test.operand)
        for c in inner:
            c["negated"] = not c.get("negated", False)
        return inner
    # Compare: self.X == val
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        field = _self_attr(test.left)
        if field and isinstance(test.ops[0], (ast.Eq, ast.NotEq)):
            val = ast_to_value(test.comparators[0])
            if val is not None:
                negated = isinstance(test.ops[0], ast.NotEq)
                return [{"field": field, "op": "==", "value": val, "negated": negated}]
    # Attribute truth test: self.Flags.REPLY  (truthy access)
    if isinstance(test, ast.Attribute):
        field = _self_attr(test)
        if field:
            return [{"field": field, "op": "truthy", "value": None, "negated": False}]
    return []


def _name_from_node(node) -> str | None:
    """Extract a class name from an AST node (Name or super() call)."""
    if isinstance(node, ast.Name):
        return node.id
    return None


def _extract_from_body(body: list, accumulated_conds: list, results: list) -> None:
    """
    Walk an if/elif/else body, accumulating conditions, and record
    (conditions, child_class) whenever we see  `return SomeClass`.
    Also handles `return {val: Class, ...}[self.field]` dict-lookup returns.
    """
    for stmt in body:
        if isinstance(stmt, ast.Return):
            val = stmt.value
            # Simple: return ClassName
            child = _name_from_node(val)
            if child and child not in ("None", "super"):
                if isinstance(val, ast.Call):
                    pass  # super() call, skip
                else:
                    results.append({
                        "conditions": list(accumulated_conds),
                        "child": child,
                    })
            # Dict-lookup: return {k: Class, ...}[self.field]
            elif (isinstance(val, ast.Subscript)
                  and isinstance(val.value, ast.Dict)):
                d = val.value
                field_expr = val.slice
                # field_expr may be self.attr
                field_name = None
                if isinstance(field_expr, ast.Attribute):
                    field_name = _self_attr(field_expr)
                for knode, vnode in zip(d.keys, d.values):
                    kval  = ast_to_value(knode)
                    child = _name_from_node(vnode)
                    if child and kval is not None:
                        extra = []
                        if field_name:
                            extra = [{"field": field_name, "op": "==",
                                      "value": kval, "negated": False}]
                        results.append({
                            "conditions": accumulated_conds + extra,
                            "child": child,
                        })
        elif isinstance(stmt, ast.If):
            new_conds = _conditions_from_test(stmt.test)
            # if-branch
            _extract_from_body(stmt.body, accumulated_conds + new_conds, results)
            # else-branch / elif: negate the if conditions
            if stmt.orelse:
                negated = []
                for c in new_conds:
                    nc = dict(c)
                    nc["negated"] = not nc.get("negated", False)
                    negated.append(nc)
                _extract_from_body(stmt.orelse, accumulated_conds + negated, results)


def extract_guess_payload_class(func_def, class_name: str) -> list[dict]:
    """
    Parse a guess_payload_class method body and return a list of binding dicts:
      {"parent": class_name, "child": str, "conditions": [...], "fn": "guess_payload_class"}
    """
    results = []
    _extract_from_body(func_def.body, [], results)
    out = []
    for r in results:
        # Deduplicate: skip if identical conditions+child already seen
        key = (r["child"], str(r["conditions"]))
        out.append({
            "fn": "guess_payload_class",
            "parent": class_name,
            "child": r["child"],
            "conditions": {
                c["field"]: c["value"]
                for c in r["conditions"]
                if c["op"] == "==" and not c.get("negated", False)
                   and isinstance(c["value"], (int, float, str))
            },
            "condition_detail": r["conditions"],  # richer, for display
        })
    # Remove duplicates (same parent+child+conditions dict)
    seen = set()
    deduped = []
    for b in out:
        key = (b["child"], json.dumps(b["conditions"], sort_keys=True))
        if key not in seen:
            seen.add(key)
            deduped.append(b)
    return deduped



def _parse_conditional_lambda(lambda_node) -> dict | None:
    """
    Parse a ConditionalField lambda: lambda pkt: <expr>
    Returns a condition dict or None if unparseable.

    Supported patterns:
      pkt.Field == value               → {"type": "eq",    "field": "Field", "value": value}
      pkt.Field != value               → {"type": "neq",   "field": "Field", "value": value}
      pkt.getfieldval("Field") == val  → same as above
      pkt.Field & mask                 → {"type": "band",  "field": "Field", "mask": mask}
      pkt.Flags.BIT                    → {"type": "flag",  "field": "Flags", "bit": "BIT"}
      not pkt.Flags.BIT                → {"type": "nflag", "field": "Flags", "bit": "BIT"}
      pkt.Field                        → {"type": "truthy","field": "Field"}
      A and B [and C...]               → {"type": "and",   "clauses": [...]}
      A or  B [or  C...]               → {"type": "or",    "clauses": [...]}
    """
    if not isinstance(lambda_node, ast.Lambda):
        return None
    return _parse_cond_expr(lambda_node.body)


def _resolve_pkt_field(node) -> str | None:
    """Return field name if node is pkt.field or pkt.getfieldval('field'), else None."""
    # pkt.field
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        if node.value.id == 'pkt':
            return node.attr
    # pkt.getfieldval("field")
    if isinstance(node, ast.Call):
        func = node.func
        if (isinstance(func, ast.Attribute) and func.attr == 'getfieldval' and
                isinstance(func.value, ast.Name) and func.value.id == 'pkt'):
            if node.args:
                v = ast_to_value(node.args[0])
                if isinstance(v, str):
                    return v
    return None


def _parse_cond_expr(body) -> dict | None:
    """Recursively parse a condition expression node."""

    # not pkt.X.Y  (nflag) or  not pkt.X (falsy)
    if isinstance(body, ast.UnaryOp) and isinstance(body.op, ast.Not):
        inner = body.operand
        if isinstance(inner, ast.Attribute) and isinstance(inner.value, ast.Attribute):
            outer = inner.value
            if isinstance(outer.value, ast.Name) and outer.value.id == 'pkt':
                return {"type": "nflag", "field": outer.attr, "bit": inner.attr}
        f = _resolve_pkt_field(inner)
        if f:
            return {"type": "falsy", "field": f}

    # pkt.X.Y  (flag bit truthy)
    if isinstance(body, ast.Attribute) and isinstance(body.value, ast.Attribute):
        outer = body.value
        if isinstance(outer.value, ast.Name) and outer.value.id == 'pkt':
            return {"type": "flag", "field": outer.attr, "bit": body.attr}

    # pkt.X == val  /  pkt.X != val  (also via getfieldval)
    if isinstance(body, ast.Compare) and len(body.ops) == 1:
        f = _resolve_pkt_field(body.left)
        if f:
            val = ast_to_value(body.comparators[0])
            if isinstance(body.ops[0], ast.Eq):
                return {"type": "eq", "field": f, "value": val}
            if isinstance(body.ops[0], ast.NotEq):
                return {"type": "neq", "field": f, "value": val}

    # pkt.X & mask  (bitwise AND — truthy if nonzero)
    if isinstance(body, ast.BinOp) and isinstance(body.op, ast.BitAnd):
        f = _resolve_pkt_field(body.left)
        if f:
            mask = ast_to_value(body.right)
            if isinstance(mask, int):
                return {"type": "band", "field": f, "mask": mask}

    # A and B  /  A or B  (compound — collect all clauses flat)
    if isinstance(body, ast.BoolOp):
        op_type = "and" if isinstance(body.op, ast.And) else "or"
        clauses = []
        for v in body.values:
            c = _parse_cond_expr(v)
            if c is None:
                return None  # give up if any clause is unparseable
            # Flatten nested same-type bool ops
            if c.get("type") == op_type:
                clauses.extend(c["clauses"])
            else:
                clauses.append(c)
        if len(clauses) >= 2:
            return {"type": op_type, "clauses": clauses}

    # pkt.X  (truthy) — also handles getfieldval
    f = _resolve_pkt_field(body)
    if f:
        return {"type": "truthy", "field": f}

    return None


def _dict_flags_to_list(d: dict) -> list:
    """
    Convert a FlagsField dict like {0x1: "V1", 0x2: "V5", 0x4: "V5EX", ...}
    to a positional list ["V1", "V5", "V5EX", None, ...] indexed by bit position.
    Non-power-of-two entries (multi-bit masks) are skipped.
    """
    bit_map = {}
    for k, v in d.items():
        try:
            k_int = int(k)
        except (TypeError, ValueError):
            continue
        if k_int > 0 and (k_int & (k_int - 1)) == 0:  # power of two
            bit_pos = k_int.bit_length() - 1
            bit_map[bit_pos] = str(v)
    if not bit_map:
        return []
    max_bit = max(bit_map.keys())
    return [bit_map.get(i) for i in range(max_bit + 1)]

# ──────────────────────────────────────────────────────────────────────────────
# Field info extraction
# ──────────────────────────────────────────────────────────────────────────────

def extract_field_info(call_node) -> dict:
    func = call_node.func
    field_type = (func.id if isinstance(func, ast.Name) else
                  func.attr if isinstance(func, ast.Attribute) else "Unknown")
    args   = [ast_to_value(a) for a in call_node.args]
    kwargs = {kw.arg: ast_to_value(kw.value) for kw in call_node.keywords}

    # Extract length_from/length_of directly from raw AST (ast_to_value drops lambdas)
    # length_from=lambda pkt: pkt.some_len_field  → "some_len_field"
    # length_of="some_field"                       → "some_field" (string, already in kwargs)
    length_from_field = None
    length_of_field   = None
    count_from_field  = None   # FieldListField: field whose value gives the item count
    count_divisor     = 1      # e.g. pkt.X / 2 means each item is 2 bytes → divisor=2
    for kw in call_node.keywords:
        if kw.arg == "length_from" and isinstance(kw.value, ast.Lambda):
            body = kw.value.body
            # pkt.field_name  (simple attribute)
            if isinstance(body, ast.Attribute) and isinstance(body.value, ast.Name):
                length_from_field = body.attr
            # pkt.field_name - something  (e.g. length - 1)
            elif isinstance(body, ast.BinOp) and isinstance(body.left, ast.Attribute):
                if isinstance(body.left.value, ast.Name):
                    length_from_field = body.left.attr
        elif kw.arg == "count_from" and isinstance(kw.value, ast.Lambda):
            body = kw.value.body
            # count_from=lambda pkt: pkt.X
            if isinstance(body, ast.Attribute) and isinstance(body.value, ast.Name):
                count_from_field = body.attr
            # count_from=lambda pkt: pkt.X / N  (bytes ÷ item_size)
            elif (isinstance(body, ast.BinOp) and
                  isinstance(body.op, (ast.Div, ast.FloorDiv)) and
                  isinstance(body.left, ast.Attribute) and
                  isinstance(body.left.value, ast.Name) and
                  isinstance(body.right, ast.Constant)):
                count_from_field = body.left.attr
                count_divisor    = int(body.right.value)
        elif kw.arg == "length_of":
            v = ast_to_value(kw.value)
            if isinstance(v, str):
                length_of_field = v
            elif isinstance(kw.value, ast.Lambda):
                length_of_field = "__auto__"   # lambda-computed; value is packet-determined
        elif kw.arg == "adjust" and isinstance(kw.value, ast.Lambda):
            length_of_field = "__auto__"       # adjust= means scapy computes final value

    name = args[0] if args else kwargs.get("name", "?")
    if not isinstance(name, str):
        name = str(name)
    default = args[1] if len(args) > 1 else kwargs.get("default", None)

    enums = None
    if field_type in ENUM_FIELD_TYPES:
        # BitEnumField(name, default, size, enum) — enum is args[3]
        # All other EnumField types: enum is args[2]
        _bit_enum_types = {"BitEnumField", "BitLenEnumField"}
        ev_idx = 3 if field_type in _bit_enum_types else 2
        ev = args[ev_idx] if len(args) > ev_idx else kwargs.get("enum", None)
        if isinstance(ev, dict):
            enums = {str(k): str(v) for k, v in ev.items()}
        elif isinstance(ev, list):
            enums = {str(i): str(v) for i, v in enumerate(ev)}
        elif isinstance(ev, str) and ev.startswith("<"):
            enums = {"ref": ev}

    flags = None
    if field_type in FLAGS_FIELD_TYPES:
        fv = args[3] if len(args) > 3 else kwargs.get("flags", None)
        if isinstance(fv, list):
            flags = fv[:]
        elif isinstance(fv, dict):
            # Dict-style FlagsField: {bit_value: "name", ...} — convert to positional list
            flags = _dict_flags_to_list(fv)
        elif isinstance(fv, str) and fv.startswith("<"):
            # Variable reference — will be resolved later in parse_project
            flags = {"ref": fv}

    size_bits = None
    base = FIELD_SIZES.get(field_type)
    if base is not None:
        size_bits = base * 8
    elif field_type in ("StrFixedLenField", "XStrFixedLenField", "NetBIOSNameField"):
        la = args[2] if len(args) > 2 else kwargs.get("length", None)
        if isinstance(la, int):
            size_bits = la * 8
    elif field_type in FLAGS_FIELD_TYPES:
        # FlagsField/MultiFlagsField: size is 3rd positional arg (bits)
        sa = args[2] if len(args) > 2 else kwargs.get("size", None)
        if isinstance(sa, int):
            size_bits = abs(sa)
    elif field_type in ("BitField", "XBitField", "BitLenField", "BitFieldLenField",
                        "BitEnumField", "BitLenEnumField"):
        # BitField(name, default, size) — size is in bits
        sa = args[2] if len(args) > 2 else kwargs.get("size", None)
        if isinstance(sa, int):
            size_bits = abs(sa)
    elif field_type in ("FieldLenField", "LEFieldLenField", "FieldThreeBytesLenField"):
        # FieldLenField(name, default, length_of, fmt, ...) — fmt is args[3] or kwarg
        # Defaults: FieldLenField fmt="H" (2B), LEFieldLenField fmt="<H" (2B)
        fa = args[3] if len(args) > 3 else kwargs.get("fmt", None)
        if fa is None:
            fa = "<H" if field_type == "LEFieldLenField" else "H"
        if isinstance(fa, str):
            bits = FMT_SIZES.get(fa) or FMT_SIZES.get(fa.lstrip("<>!="))
            if bits:
                size_bits = bits
        if size_bits is None and field_type == "FieldThreeBytesLenField":
            size_bits = 24
    elif field_type == "LenField":
        # LenField(name, default, fmt="H") — fmt is args[2] or kwarg
        fa = args[2] if len(args) > 2 else kwargs.get("fmt", "H")
        if isinstance(fa, str):
            bits = FMT_SIZES.get(fa) or FMT_SIZES.get(fa.lstrip("<>!="))
            if bits:
                size_bits = bits
        if size_bits is None:
            size_bits = 16  # default "H"
    elif field_type in ("EnumField", "CharEnumField"):
        # EnumField(name, default, enum, fmt="H") — fmt kwarg determines size
        fa = kwargs.get("fmt", None)
        if isinstance(fa, str):
            bits = FMT_SIZES.get(fa) or FMT_SIZES.get(fa.lstrip("<>!="))
            if bits:
                size_bits = bits
        if size_bits is None:
            size_bits = 16  # default fmt="H"
    elif field_type in ("NBytesField", "XNBytesField"):
        # NBytesField(name, default, sz) — sz is byte count
        sa = args[2] if len(args) > 2 else kwargs.get("sz", None)
        if isinstance(sa, int):
            size_bits = sa * 8
    # Name-fragment fallback: for unknown field types, infer size from class name
    if size_bits is None and field_type not in FIELD_SIZES:
        for frag, nbytes in _NAME_SIZE_FRAGMENTS:
            if frag in field_type:
                size_bits = nbytes * 8
                break

    # ── FieldListField: extract item size and enum/flags from the template field (arg[2]) ─
    item_size_bits = None
    if field_type == "FieldListField" and len(call_node.args) > 2:
        tmpl_node = call_node.args[2]
        if isinstance(tmpl_node, ast.Call):
            try:
                tmpl_info = extract_field_info(tmpl_node)
                item_size_bits = tmpl_info.get("size_bits")
                # Promote enums/flags so list items get popup functionality
                if enums is None and tmpl_info.get("enums"):
                    enums = tmpl_info["enums"]
                if flags is None and tmpl_info.get("flags"):
                    flags = tmpl_info["flags"]
            except Exception:
                pass

    # ── MultipleTypeField: extract name from default, parse all variants ─────────
    mtf_variants = None  # list of {field_type, condition} for each conditional variant
    mtf_default_type = None
    if field_type == "MultipleTypeField" and len(call_node.args) >= 2:
        # arg0: list of (field_call, lambda_cond) tuples
        # arg1: default field_call
        variants_node = call_node.args[0]
        default_node  = call_node.args[1]
        # Extract name and type from the default field
        if isinstance(default_node, ast.Call):
            df = default_node.func
            mtf_default_type = (df.id if isinstance(df, ast.Name) else
                                df.attr if isinstance(df, ast.Attribute) else None)
            if default_node.args:
                raw_name = ast_to_value(default_node.args[0])
                if isinstance(raw_name, str):
                    name = raw_name
        # Extract each (field, lambda) variant
        if isinstance(variants_node, ast.List):
            mtf_variants = []
            for elt in variants_node.elts:
                if not (isinstance(elt, ast.Tuple) and len(elt.elts) >= 2):
                    continue
                fld_node, lam_node = elt.elts[0], elt.elts[1]
                v_type = None
                if isinstance(fld_node, ast.Call):
                    vf = fld_node.func
                    v_type = (vf.id if isinstance(vf, ast.Name) else
                              vf.attr if isinstance(vf, ast.Attribute) else None)
                cond = _parse_conditional_lambda(lam_node)
                mtf_variants.append({"field_type": v_type, "condition": cond})

    # ── Transparent wrappers: HiddenField, Emph ─────────────────────────────────
    # These are purely display/dissection hints that wrap a real field.
    # If args[0] is a parseable field call, fully unwrap and use the inner field's
    # data instead — so e.g. HiddenField(BitField("x", 0, 1)) becomes BitField "x".
    TRANSPARENT_WRAPPERS = {"HiddenField", "Emph"}
    if field_type in TRANSPARENT_WRAPPERS and len(call_node.args) >= 1:
        inner_node = call_node.args[0]
        if isinstance(inner_node, ast.Call):
            try:
                inner_info = extract_field_info(inner_node)
                # Only promote if the inner field has a useful type we recognise
                if inner_info.get("size_bits") or inner_info.get("field_type") not in (None, "Unknown"):
                    # Replace all properties with the inner field's — full unwrap
                    field_type       = inner_info["field_type"]
                    name             = inner_info["name"]
                    default          = inner_info.get("default", default)
                    enums            = inner_info.get("enums")
                    flags            = inner_info.get("flags")
                    size_bits        = inner_info.get("size_bits")
                    length_from_field = inner_info.get("length_from_field")
                    length_of_field  = inner_info.get("length_of_field")
                    count_from_field = inner_info.get("count_from_field")
                    count_divisor    = inner_info.get("count_divisor", 1)
                    item_size_bits   = inner_info.get("item_size_bits")
            except Exception:
                pass

    inner = None
    condition = None  # parsed ConditionalField lambda condition
    if field_type in ("ConditionalField", "ReversePadField", "PadField"):
        ia = args[0] if args else None
        if isinstance(ia, dict) and "__call__" in ia:
            inner_type   = ia["__call__"]
            inner_iargs  = ia.get("__args__", [])
            inner_name   = inner_iargs[0] if inner_iargs else "?"
            if not isinstance(inner_name, str):
                inner_name = str(inner_name)
            inner = {"type": inner_type, "name": inner_name}
            if inner_name and inner_name != "?":
                name = inner_name
            if size_bits is None:
                ib = FIELD_SIZES.get(inner_type)
                if ib is not None:
                    size_bits = ib * 8
        # Fully re-parse the inner field node and promote popup-capable properties
        if field_type == "ConditionalField" and len(call_node.args) >= 1:
            inner_node = call_node.args[0]
            if isinstance(inner_node, ast.Call):
                try:
                    inner_info = extract_field_info(inner_node)
                    # Promote all properties that affect visualiser behaviour
                    if enums is None and inner_info.get("enums"):
                        enums = inner_info["enums"]
                    if flags is None and inner_info.get("flags"):
                        flags = inner_info["flags"]
                    if size_bits is None and inner_info.get("size_bits"):
                        size_bits = inner_info["size_bits"]
                    if length_from_field is None and inner_info.get("length_from_field"):
                        length_from_field = inner_info["length_from_field"]
                    if length_of_field is None and inner_info.get("length_of_field"):
                        length_of_field = inner_info["length_of_field"]
                    if not (length_of_field or length_of_field == "__auto__") and inner_info.get("auto_length"):
                        length_of_field = "__auto__"
                    if count_from_field is None and inner_info.get("count_from_field"):
                        count_from_field = inner_info["count_from_field"]
                        count_divisor = inner_info.get("count_divisor", 1)
                    if item_size_bits is None and inner_info.get("item_size_bits"):
                        item_size_bits = inner_info["item_size_bits"]
                    if packet_class is None and inner_info.get("packet_class"):
                        packet_class = inner_info["packet_class"]
                    if not packet_classes and inner_info.get("packet_classes"):
                        packet_classes = inner_info["packet_classes"]
                    if inner_info.get("is_str_len"):
                        pass  # is_str_len promoted below via is_str_len flag on outer field dict
                except Exception:
                    pass
        # Parse the condition lambda from the raw AST (2nd arg, before ast_to_value loses it)
        if field_type == "ConditionalField" and len(call_node.args) >= 2:
            condition = _parse_conditional_lambda(call_node.args[1])

    # Recursively scan the entire converted-value tree for all PacketField/PacketLenField/
    # PacketListField calls and collect their embedded class arguments.
    def _find_all_packet_classes(obj, found=None) -> list:
        if found is None:
            found = []
        if isinstance(obj, dict) and "__call__" in obj:
            ct = obj["__call__"]
            if ct in ("PacketField", "PacketLenField", "PacketListField"):
                iargs = obj.get("__args__", [])
                cls_arg = iargs[2] if len(iargs) > 2 else obj.get("__kwargs__", {}).get("cls")
                if isinstance(cls_arg, str) and cls_arg.startswith("<") and cls_arg.endswith(">"):
                    pc = cls_arg[1:-1]
                    if pc not in found:
                        found.append(pc)
            for sub in obj.get("__args__", []):
                _find_all_packet_classes(sub, found)
            for sub in obj.get("__kwargs__", {}).values():
                _find_all_packet_classes(sub, found)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _find_all_packet_classes(item, found)
        return found

    # Collect all embedded packet classes: the primary one (packet_class) is the first found,
    # extras are stored in packet_classes list for the hierarchy builder to use.
    packet_class = None
    packet_classes = []
    if field_type in ("PacketField", "PacketLenField", "PacketListField"):
        cls_arg = args[2] if len(args) > 2 else kwargs.get("cls")
        if isinstance(cls_arg, str) and cls_arg.startswith("<") and cls_arg.endswith(">"):
            packet_class = cls_arg[1:-1]
            packet_classes = [packet_class]
    else:
        # Search all args recursively for nested PacketFields
        packet_classes = _find_all_packet_classes(args)
        if packet_classes:
            packet_class = packet_classes[0]

    return {
        "field_type": field_type,
        "name": name,
        "default": str(default) if default is not None else None,
        "enums": enums,
        "flags": flags,
        "size_bits": size_bits,
        "inner": inner,
        "condition": condition,
        "packet_class": packet_class,
        "packet_classes": packet_classes,
        "is_conditional": field_type == "ConditionalField",
        "is_variable": (size_bits is None and
                        field_type not in ("ConditionalField", "ReversePadField")),
        "length_from_field": length_from_field,   # e.g. "session_id_length" for StrLenField
        "length_of_field":   length_of_field if length_of_field != "__auto__" else None,
        "auto_length":       length_of_field is not None,   # any length_of = scapy computes it
        "is_str_len":        field_type in ("StrLenField","XStrLenField","XLEStrLenField",
                                           "StrLenFieldUtf16","StrLenEnumField","BoundStrLenField") or
                             (field_type == "ConditionalField" and inner is not None and
                              inner.get("type","") in ("StrLenField","XStrLenField","XLEStrLenField",
                                                       "StrLenFieldUtf16","StrLenEnumField","BoundStrLenField")),
        "count_from_field":  count_from_field,   # FieldListField: field giving item count
        "count_divisor":     count_divisor,       # divide count_from value by this (e.g. bytes/2)
        "item_size_bits":    item_size_bits,      # size of each repeated item in bits
        "mtf_variants": mtf_variants,
        "mtf_default_type": mtf_default_type,
        "_raw_arg2": args[2] if len(args) > 2 else kwargs.get("cls"),
    }



def _collect_class_refs_from_body(fn_node) -> list[str]:
    """
    Walk a method body and collect every bare Name node that looks like a
    class reference (CamelCase or ALL_CAPS_WITH_UNDERSCORES) being used in:
      - a Call (ClassName(...))
      - a dict value ({key: ClassName})
      - an assignment RHS (cls = ClassName)
      - an if/else/ternary value
    Returns a deduplicated list of candidate class names.
    """
    candidates = []
    for node in ast.walk(fn_node):
        # ClassName(args) — a call to a class constructor
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                name = func.id
                if name[0].isupper() or name.startswith('_'):
                    candidates.append(name)
        # Dict values: {key: ClassName}
        elif isinstance(node, ast.Dict):
            for val in node.values:
                if isinstance(val, ast.Name):
                    name = val.id
                    if name[0].isupper() or name.startswith('_'):
                        candidates.append(name)
        # Assignment RHS: cls = ClassName
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Name):
                name = node.value.id
                if name[0].isupper() or name.startswith('_'):
                    candidates.append(name)
        # Augmented assign / annotated assign
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            val = getattr(node, 'value', None)
            if isinstance(val, ast.Name):
                name = val.id
                if name and (name[0].isupper() or name.startswith('_')):
                    candidates.append(name)
    # Deduplicate preserving order
    seen = set()
    out = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out

# ──────────────────────────────────────────────────────────────────────────────
# Per-file parsing
# ──────────────────────────────────────────────────────────────────────────────

def parse_file(filepath: str) -> dict:
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        source = f.read()
    # Strip Python 2-only syntax that breaks ast.parse in Python 3:
    #  - Long integer literals like 0xffffffffL or 123L → drop the trailing L
    #  - print statements (print "x") → print("x")
    import re as _re
    source = _re.sub(r'\b(\d+[Ll])\b', lambda m: m.group(1)[:-1], source)
    source = _re.sub(r'0x([0-9a-fA-F]+)[Ll]\b', r'0x\1', source)
    try:
        tree = ast.parse(source, filename=filepath)
    except SyntaxError as e:
        print(f"  [WARN] SyntaxError in {filepath}: {e}", file=sys.stderr)
        return {}

    classes      = {}
    global_dicts = {}
    global_lists = {}
    global_field_vars = {}  # name → extract_field_info result for top-level field assignments
    bind_calls   = []

    # Pass 1: top-level constants
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not (len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        vname = node.targets[0].id
        if isinstance(node.value, ast.Dict):
            val = ast_to_value(node.value)
            if isinstance(val, dict):
                global_dicts[vname] = {str(k): str(v) for k, v in val.items()}
        elif isinstance(node.value, (ast.List, ast.Tuple, ast.BinOp)):
            val = ast_to_value(node.value)
            if isinstance(val, list):
                global_lists[vname] = val
        elif isinstance(node.value, ast.Call):
            # Could be a single field instance: test = BitField("sf_reserved", 0, 1)
            try:
                field_info = extract_field_info(node.value)
                if field_info.get("field_type") not in (None, "Unknown"):
                    global_field_vars[vname] = field_info
            except Exception:
                pass

    # Pass 1b: Python Enum/IntEnum/IntFlag class definitions → extract as global_dicts
    _ENUM_BASES = {"Enum", "IntEnum", "IntFlag", "Flag", "StrEnum"}
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        bases = {b.id if isinstance(b, ast.Name) else b.attr if isinstance(b, ast.Attribute) else ""
                 for b in node.bases}
        if not bases.intersection(_ENUM_BASES):
            continue
        enum_map = {}
        for item in node.body:
            if not isinstance(item, ast.Assign):
                continue
            for t in item.targets:
                if not isinstance(t, ast.Name):
                    continue
                val = ast_to_value(item.value)
                if isinstance(val, int):
                    enum_map[str(val)] = t.id
                elif isinstance(val, str):
                    enum_map[val] = t.id
        if enum_map:
            global_dicts[node.name] = enum_map

    # Pass 2: class definitions
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue

        bases = []
        for b in node.bases:
            if isinstance(b, ast.Name):        bases.append(b.id)
            elif isinstance(b, ast.Attribute): bases.append(b.attr)

        display_name          = None
        raw_fields_node       = None
        guess_fn_node         = None
        method_dispatch_nodes = {}

        for item in node.body:
            if isinstance(item, ast.Assign):
                for t in item.targets:
                    if not isinstance(t, ast.Name):
                        continue
                    if t.id == "fields_desc":
                        raw_fields_node = item.value
                    elif t.id == "name":
                        display_name = ast_to_value(item.value)
            elif isinstance(item, ast.FunctionDef):
                if item.name == "guess_payload_class":
                    guess_fn_node = item
                elif item.name in ("post_dissect", "m2i", "getfield"):
                    method_dispatch_nodes.setdefault(item.name, item)

        # Build field_elements
        field_elements = []
        fields_desc_explicit = raw_fields_node is not None  # True even if the list is empty
        if raw_fields_node is not None:
            for elt in flatten_fields_list_node(raw_fields_node):
                if isinstance(elt, ast.Call):
                    field_elements.append({"kind": "call", "data": extract_field_info(elt)})
                elif isinstance(elt, ast.Subscript):
                    ref = get_subscript_slice(elt)
                    if ref:
                        cname, start, stop, step = ref
                        field_elements.append({
                            "kind": "ref", "class": cname,
                            "start": start, "stop": stop,
                            "step": step if step is not None else 1,
                        })
                elif isinstance(elt, ast.Name):
                    field_elements.append({"kind": "varref", "name": elt.id})

        # Extract guess_payload_class bindings
        guess_bindings = []
        if guess_fn_node is not None:
            guess_bindings = extract_guess_payload_class(guess_fn_node, node.name)

        # Extract class refs from post_dissect / m2i method bodies
        method_dispatch = {}
        for method_name, fn_node in method_dispatch_nodes.items():
            refs = _collect_class_refs_from_body(fn_node)
            if refs:
                method_dispatch[method_name] = refs

        classes[node.name] = {
            "class_name":      node.name,
            "display_name":    display_name or node.name,
            "bases":           bases,
            "field_elements":  field_elements,
            "fields_desc_explicit": fields_desc_explicit,
            "file":            os.path.basename(filepath),
            "method_dispatch": method_dispatch,  # {"post_dissect": [...], "m2i": [...]}
        }
        bind_calls.extend(guess_bindings)

    # Pass 3: bind_layers / bind_top_down calls
    for node in tree.body:
        if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
            continue
        func    = node.value.func
        fn_name = func.id if isinstance(func, ast.Name) else None
        if fn_name not in ("bind_layers", "bind_top_down"):
            continue
        args   = node.value.args
        kwargs = {kw.arg: ast_to_value(kw.value) for kw in node.value.keywords}
        if len(args) < 2:
            continue
        parent = args[0].id if isinstance(args[0], ast.Name) else str(ast_to_value(args[0]))
        child  = args[1].id if isinstance(args[1], ast.Name) else str(ast_to_value(args[1]))
        bind_calls.append({
            "fn": fn_name, "parent": parent,
            "child": child, "conditions": kwargs,
        })

    return {
        "classes":      classes,
        "global_dicts": global_dicts,
        "global_lists": global_lists,
        "global_field_vars": global_field_vars,
        "bind_calls":   bind_calls,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Cross-file field resolution
# ──────────────────────────────────────────────────────────────────────────────

def resolve_fields(class_key: str, all_classes: dict, depth: int = 0, all_field_vars: dict = None) -> list:
    if depth > 12:
        return []
    cls = all_classes.get(class_key)
    if cls is None:
        return []
    result = []
    for elem in cls.get("field_elements", []):
        kind = elem["kind"]
        if kind == "call":
            result.append(elem["data"])
        elif kind == "varref":
            # Module-level variable reference — look up in all_field_vars
            name = elem["name"]
            if all_field_vars and name in all_field_vars:
                result.append(all_field_vars[name])
            # If not found, skip (might be a class name used as inherit)
            elif name in all_classes:
                result.extend(resolve_fields(name, all_classes, depth + 1, all_field_vars))
        elif kind == "ref":
            ref_fields = resolve_fields(elem["class"], all_classes, depth + 1, all_field_vars)
            start = elem.get("start")
            stop  = elem.get("stop")
            step  = elem.get("step", 1) or 1
            result.extend(ref_fields[start:stop:step])
        elif kind == "inherit":
            result.extend(resolve_fields(elem["class"], all_classes, depth + 1, all_field_vars))
    return result


# ──────────────────────────────────────────────────────────────────────────────
# Hierarchy tree builder
# ──────────────────────────────────────────────────────────────────────────────

def build_hierarchy(classes: dict, bind_calls: list) -> list:
    """
    Build a nested tree for the sidebar using all bind relationships.
    Each node has:
      {"key": str, "sublayers": [...], "child_classes": [...],
       "bind_label": str|None, "bind_fn": str|None}
    - sublayers:     bind_layers / guess_payload_class / method_dispatch / packet_field
    - child_classes: inherits (direct Python subclasses)
    """
    SUBLAYER_FNS = {"bind_layers", "bind_top_down", "guess_payload_class",
                    "method_dispatch", "packet_field"}

    sublayer_of:  dict[str, list[dict]] = defaultdict(list)
    inherit_of:   dict[str, list[dict]] = defaultdict(list)
    # track which classes appear as a child in ANY relationship
    all_sub_children: set[str] = set()
    all_inh_children: set[str] = set()
    seen_edges: set[tuple] = set()

    for b in bind_calls:
        parent = b["parent"]
        child  = b["child"]
        if child not in classes:
            continue
        if parent == child:  # skip self-loops (e.g. TLSv1RecordLayer → itself)
            continue
        fn = b.get("fn", "bind_layers")
        edge = (parent, child, fn)
        if edge in seen_edges:
            continue
        seen_edges.add(edge)

        conds = b.get("conditions", {})
        if conds:
            parts = [f"{k}=0x{v:x}" if isinstance(v, int) else f"{k}={v}"
                     for k, v in conds.items()]
            label = ", ".join(parts)
        else:
            label = None
        if fn == "packet_field" and not label:
            label = b.get("field_name") or None
        if fn == "method_dispatch" and not label:
            label = b.get("method") or None

        entry = {"key": child, "bind_label": label, "bind_fn": fn,
                 "sublayers": [], "child_classes": [],
                 "_sort_val": next(iter(conds.values())) if conds else None}

        if fn == "inherits":
            all_inh_children.add(child)
            inherit_of[parent].append(entry)
        else:
            all_sub_children.add(child)
            sublayer_of[parent].append(entry)

    # Roots: classes that are not sublayer-children of any OTHER class.
    # For cycles (e.g. TLSv1RecordLayer ↔ TLSv1ClientHello), break by choosing the class
    # that has the greatest out-degree (most sublayers) as the root of the cycle.
    # 1. Build child→parents map (only non-inherits, non-self edges)
    parents_of: dict[str, set] = defaultdict(set)
    for b in bind_calls:
        p, c = b.get("parent"), b.get("child")
        if b.get("fn") == "inherits" or p == c or c not in classes:
            continue
        parents_of[c].add(p)

    # 2. Find strongly-connected components (Tarjan) to detect mutual dependencies
    def tarjan_sccs(nodes, children_fn):
        index_counter = [0]
        stack = []
        lowlink, index, on_stack = {}, {}, {}
        sccs = []
        def strongconnect(v):
            index[v] = lowlink[v] = index_counter[0]
            index_counter[0] += 1
            stack.append(v); on_stack[v] = True
            for w in children_fn(v):
                if w not in index:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif on_stack.get(w):
                    lowlink[v] = min(lowlink[v], index[w])
            if lowlink[v] == index[v]:
                scc = []
                while True:
                    w = stack.pop(); on_stack[w] = False; scc.append(w)
                    if w == v: break
                sccs.append(scc)
        for v in nodes:
            if v not in index:
                strongconnect(v)
        return sccs

    # Build forward graph for Tarjan (only sublayer edges between known classes)
    fwd: dict[str, list] = defaultdict(list)
    for b in bind_calls:
        p, c = b.get("parent"), b.get("child")
        if b.get("fn") != "inherits" and p != c and p in classes and c in classes:
            fwd[p].append(c)

    sccs = tarjan_sccs(list(classes.keys()), lambda v: fwd[v])
    # Node → SCC representative (lowest-sorted key in scc)
    node_scc = {}
    for scc in sccs:
        rep = min(scc)
        for n in scc: node_scc[n] = rep

    # 3. Condensed DAG: SCC → parent SCCs
    scc_parents: dict[str, set] = defaultdict(set)
    for b in bind_calls:
        p, c = b.get("parent"), b.get("child")
        if b.get("fn") == "inherits" or p == c or p not in classes or c not in classes:
            continue
        sp, sc = node_scc[p], node_scc[c]
        if sp != sc:
            scc_parents[sc].add(sp)

    # 4. Root SCCs have no parents in the condensed DAG
    root_sccs = {node_scc[k] for k in classes} - set(scc_parents.keys())
    # Within a root SCC (cycle), pick the member with most outgoing sublayer edges as the root
    scc_members: dict[str, list] = defaultdict(list)
    for k in classes: scc_members[node_scc[k]].append(k)

    roots_keys = []
    for scc_rep in sorted(root_sccs):
        members = scc_members[scc_rep]
        # Filter out inheritance children — they're never roots
        non_inh = [m for m in members if m not in all_inh_children]
        if not non_inh:
            continue  # entire SCC is inheritance children, skip
        if len(non_inh) == 1:
            roots_keys.append(non_inh[0])
        else:
            # pick member with highest out-degree as root of cycle
            best = max(non_inh, key=lambda m: len(fwd[m]))
            roots_keys.append(best)
            # remaining cycle members also treated as roots
            for m in sorted(non_inh):
                if m != best:
                    roots_keys.append(m)
    # Catch any classes not reachable via sublayer edges and not inheritance children
    roots_keys_set = set(roots_keys)
    for k in sorted(classes):
        if k not in all_inh_children and k not in roots_keys_set:
            # Only add if it has no sublayer parents (to avoid duplication)
            has_sublayer_parent = any(
                b.get("fn") != "inherits" and b.get("child") == k and b.get("parent") != k
                for b in bind_calls
                if b.get("parent") in classes
            )
            if not has_sublayer_parent:
                roots_keys.append(k)


    def _sublayer_sort_key(x):
        label = x.get("bind_label")
        # Sort by numeric value if label looks like a number, else alphabetically,
        # with unlabelled entries last
        if label is None:
            return (2, 0, x["key"])
        try:
            return (0, int(label, 0), x["key"])  # numeric (hex or decimal)
        except (ValueError, TypeError):
            return (1, 0, str(label).lower() + '\x00' + x["key"])  # alphabetic

    def build_node(key: str, visited: set) -> dict:
        node = {"key": key, "sublayers": [], "child_classes": [],
                "bind_label": None, "bind_fn": None}
        if key in visited:
            return node
        visited = visited | {key}
        seen_sub = set()
        for c in sorted(sublayer_of.get(key, []), key=_sublayer_sort_key):
            if c["key"] in seen_sub:
                continue
            seen_sub.add(c["key"])
            child_node = build_node(c["key"], visited)
            child_node["bind_label"] = c["bind_label"]
            child_node["bind_fn"]    = c["bind_fn"]
            node["sublayers"].append(child_node)
        seen_inh = set()
        for c in sorted(inherit_of.get(key, []), key=lambda x: x["key"]):
            if c["key"] in seen_inh:
                continue
            seen_inh.add(c["key"])
            child_node = build_node(c["key"], visited)
            child_node["bind_label"] = None
            child_node["bind_fn"]    = "inherits"
            node["child_classes"].append(child_node)
        return node

    tree = []
    for k in sorted(roots_keys):
        if k in classes:
            tree.append(build_node(k, set()))

    return tree


# ──────────────────────────────────────────────────────────────────────────────
# Project parser
# ──────────────────────────────────────────────────────────────────────────────

# External scapy base classes (imported from other scapy modules) that are
# themselves Packet subclasses. When we see these as a base and can't find
# their definition in the parsed files we treat them as Packet-compatible.
KNOWN_PACKET_BASES = {
    "Packet",
    "_NTLMPayloadPacket",
    "DNSCompressedPacket",
    "ASN1_Packet",
    "NBTSession",       # itself a Packet subclass in scapy.layers.netbios
}


def is_packet_class(class_key: str, all_classes: dict, _seen: set = None) -> bool:
    """
    Returns True if class_key transitively inherits from Packet (or a known
    external Packet base). Uses a visited set to guard against cycles.
    """
    if _seen is None:
        _seen = set()
    if class_key in _seen:
        return False
    _seen.add(class_key)

    cls = all_classes.get(class_key)
    if cls is None:
        # Unknown class — treat as Packet if it's in KNOWN_PACKET_BASES
        return class_key in KNOWN_PACKET_BASES

    for base in cls.get("bases", []):
        if base in KNOWN_PACKET_BASES:
            return True
        if is_packet_class(base, all_classes, _seen):
            return True
    return False


def parse_project(directory: str) -> dict:
    all_classes = {}
    all_dicts   = {}
    all_dicts       = {}
    all_lists       = {}
    all_field_vars  = {}
    all_binds   = []

    p = Path(directory)
    if p.is_file() and p.suffix == ".py":
        py_files = [p]
    else:
        py_files = sorted(p.rglob("*.py"))
    print(f"Found {len(py_files)} Python file(s).", file=sys.stderr)
    for fp in py_files:
        print(f"  Parsing {fp.name} …", file=sys.stderr)
        r = parse_file(str(fp))
        all_classes.update(r.get("classes", {}))
        all_dicts.update(r.get("global_dicts", {}))
        all_lists.update(r.get("global_lists", {}))
        all_field_vars.update(r.get("global_field_vars", {}))
        all_binds.extend(r.get("bind_calls", []))

    # Build set of custom field types that are subclasses of PacketField/PacketLenField/PacketListField
    # so that fields like _NextPacketListField("files", [], FILE_BOTH_DIR_INFORMATION) are handled.
    PACKET_FIELD_BASES = {"PacketField", "PacketLenField", "PacketListField"}
    packetfield_subtypes: set[str] = set()
    # Iterate to handle chains (A->PacketListField, B->A)
    changed = True
    while changed:
        changed = False
        for cname, cls in all_classes.items():
            if cname not in packetfield_subtypes:
                if any(b in PACKET_FIELD_BASES or b in packetfield_subtypes for b in cls.get("bases", [])):
                    packetfield_subtypes.add(cname)
                    changed = True

    # Patch packet_class on any field whose field_type is a packetfield subtype
    # and whose packet_class wasn't already resolved by extract_field_info.
    # Also deep-search args of ALL fields for nested packetfield subtype calls
    # (e.g. _NTLMPayloadField wrapping a _NextPacketListField wrapping FILE_NOTIFY_INFORMATION).
    ALL_PKTFIELD_TYPES = PACKET_FIELD_BASES | packetfield_subtypes

    def _find_pkt_classes_deep(obj, found=None):
        """Recursively find packet class names inside an ast_to_value structure,
        recognising both builtin PacketField names and discovered subtypes."""
        if found is None:
            found = []
        if isinstance(obj, dict) and "__call__" in obj:
            ct = obj["__call__"]
            if ct in ALL_PKTFIELD_TYPES:
                iargs = obj.get("__args__", [])
                cls_arg = iargs[2] if len(iargs) > 2 else obj.get("__kwargs__", {}).get("cls")
                if isinstance(cls_arg, str) and cls_arg.startswith("<") and cls_arg.endswith(">"):
                    pc = cls_arg[1:-1]
                    if pc not in found:
                        found.append(pc)
            for sub in obj.get("__args__", []):
                _find_pkt_classes_deep(sub, found)
            for sub in obj.get("__kwargs__", {}).values():
                _find_pkt_classes_deep(sub, found)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _find_pkt_classes_deep(item, found)
        return found

    for cls in all_classes.values():
        for elem in cls.get("field_elements", []):
            if elem["kind"] != "call":
                continue
            field = elem["data"]
            # Direct PacketField subtype with missing packet_class — use _raw_arg2
            if not field.get("packet_class") and field["field_type"] in packetfield_subtypes:
                raw2 = field.get("_raw_arg2")
                if isinstance(raw2, str) and raw2.startswith("<") and raw2.endswith(">"):
                    pc = raw2[1:-1]
                    field["packet_class"]   = pc
                    field["packet_classes"] = [pc]
            # Any field type — deep-search raw args for nested packetfield subtypes
            if not field.get("packet_class"):
                raw2 = field.get("_raw_arg2")
                found = _find_pkt_classes_deep(raw2) if raw2 is not None else []
                if found:
                    field["packet_class"]   = found[0]
                    field["packet_classes"] = found

    # Resolve enum/flags variable references
    for cls in all_classes.values():
        for elem in cls.get("field_elements", []):
            if elem["kind"] != "call":
                continue
            field = elem["data"]
            if isinstance(field.get("enums"), dict) and "ref" in field["enums"]:
                ref = field["enums"]["ref"]
                if isinstance(ref, str) and ref.startswith("<") and ref.endswith(">"):
                    dn = ref[1:-1]
                    if dn in all_dicts:
                        field["enums"] = all_dicts[dn]
            # Resolve dict-style flags ref: {"ref": "<VARNAME>"} -> convert dict to list
            if isinstance(field.get("flags"), dict) and "ref" in field["flags"]:
                ref = field["flags"]["ref"]
                if isinstance(ref, str) and ref.startswith("<") and ref.endswith(">"):
                    dn = ref[1:-1]
                    if dn in all_dicts:
                        field["flags"] = _dict_flags_to_list(all_dicts[dn])
                    elif dn in all_lists:
                        field["flags"] = all_lists[dn]
            if isinstance(field.get("flags"), list):
                resolved = []
                for f in field["flags"]:
                    if isinstance(f, str) and f.startswith("<") and f.endswith(">"):
                        ln = f[1:-1]
                        if ln in all_lists:
                            resolved.extend(all_lists[ln])
                            continue
                    resolved.append(f)
                field["flags"] = resolved

    # Pre-resolve every class to a flat field list — Packet subclasses only
    resolved = {}
    for key, cls in all_classes.items():
        if not is_packet_class(key, all_classes):
            continue
        resolved[key] = {
            "class_name":   cls["class_name"],
            "display_name": cls["display_name"],
            "bases":        cls["bases"],
            "file":         cls["file"],
            "fields":       resolve_fields(key, all_classes, all_field_vars=all_field_vars),
            "fields_desc_explicit": cls.get("fields_desc_explicit", False),
        }

    # ── Synthesise binds from post_dissect and m2i method dispatch ──────────────
    # For post_dissect: parent = the class that owns the method
    # For m2i: the class is a custom field type; find packet classes that USE it as a field type
    #          and treat THOSE packets as the parent

    # Build a map: constructor_name -> packet_classes that use it anywhere in their
    # class body AST (catches nested uses inside _NTLMPayloadField etc.)
    custom_ctor_users: dict[str, list[str]] = {}
    for fp in sorted(Path(directory).rglob("*.py")):
        try:
            source = fp.read_text(encoding="utf-8", errors="replace")
            tree   = ast.parse(source)
        except Exception:
            continue
        for cls_node in tree.body:
            if not isinstance(cls_node, ast.ClassDef):
                continue
            if cls_node.name not in resolved:
                continue
            for node in ast.walk(cls_node):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = (func.id if isinstance(func, ast.Name) else
                            func.attr if isinstance(func, ast.Attribute) else None)
                    if name:
                        custom_ctor_users.setdefault(name, [])
                        if cls_node.name not in custom_ctor_users[name]:
                            custom_ctor_users[name].append(cls_node.name)

    seen_method_edges: set = set()
    for cls_key, raw_cls in all_classes.items():
        md = raw_cls.get("method_dispatch", {})
        for method_name, refs in md.items():
            children = [r for r in refs if r in resolved]
            if not children:
                continue

            if method_name == "post_dissect":
                if cls_key in resolved:
                    parents = [cls_key]
                else:
                    continue
            elif method_name in ("m2i", "getfield"):
                # cls_key is a custom field class; find packet classes that instantiate it
                parents = custom_ctor_users.get(cls_key, [])
                if not parents:
                    continue
            else:
                continue

            for parent in parents:
                for child in children:
                    edge = (parent, child)
                    if edge in seen_method_edges:
                        continue
                    seen_method_edges.add(edge)
                    all_binds.append({
                        "fn": "method_dispatch",
                        "method": method_name,
                        "parent": parent,
                        "child": child,
                        "conditions": {},
                    })

    # ── Synthesise bind entries from PacketField / PacketLenField / PacketListField
    # embeddings so they appear in the hierarchy tree.
    seen_pkt_edges: set = set()
    for parent_key, cls in resolved.items():
        for field in cls["fields"]:
            # Use packet_classes (all embedded classes) if available, else fall back to packet_class
            children = field.get("packet_classes") or (
                [field["packet_class"]] if field.get("packet_class") else []
            )
            for child in children:
                if not child or child not in resolved:
                    continue
                edge = (parent_key, child)
                if edge in seen_pkt_edges:
                    continue
                seen_pkt_edges.add(edge)
                all_binds.append({
                    "fn": "packet_field",
                    "parent": parent_key,
                    "child": child,
                    "conditions": {},
                    "field_name": field["name"],
                })

    # ── Synthesise inheritance bindings ──────────────────────────────────────
    seen_inherit_edges: set = set()
    for cls_key, raw_cls in all_classes.items():
        if cls_key not in resolved:
            continue
        for base in raw_cls.get("bases", []):
            if base in resolved and base not in KNOWN_PACKET_BASES:
                edge = (base, cls_key)
                if edge not in seen_inherit_edges:
                    seen_inherit_edges.add(edge)
                    all_binds.append({
                        "fn": "inherits",
                        "parent": base,
                        "child": cls_key,
                        "conditions": {},
                    })

    # Count sources
    n_bind    = sum(1 for b in all_binds if b["fn"] in ("bind_layers", "bind_top_down"))
    n_guess   = sum(1 for b in all_binds if b["fn"] == "guess_payload_class")
    n_pkt     = sum(1 for b in all_binds if b["fn"] == "packet_field")
    n_method  = sum(1 for b in all_binds if b["fn"] == "method_dispatch")
    n_inherit = sum(1 for b in all_binds if b["fn"] == "inherits")
    print(f"  {n_bind} bind_layers/bind_top_down calls", file=sys.stderr)
    print(f"  {n_guess} guess_payload_class branches", file=sys.stderr)
    print(f"  {n_pkt} PacketField embeddings", file=sys.stderr)
    print(f"  {n_method} method dispatch bindings (post_dissect/m2i/getfield)", file=sys.stderr)
    print(f"  {n_inherit} inheritance relationships", file=sys.stderr)

    # ── Flatten fieldless intermediate classes ───────────────────────────────────
    # Classes with no fields: either abstract intermediates (no sublayers/children will
    # use them) or named leaf variants that simply inherit all fields from their parent.
    # Strategy: a fieldless class that has a named inheritance parent WITH fields is a
    # "leaf variant" — copy the parent's fields so it shows meaningfully in the visualiser.
    # Only truly abstract intermediates (no meaningful parent or parent also fieldless) get hidden.

    # Build inherits parent map from all_binds (before any remapping)
    _inh_parent_map = {}
    for b in all_binds:
        if b["fn"] == "inherits":
            _inh_parent_map[b["child"]] = b["parent"]

    # Build a set of classes that are parents of inheriting children
    _inh_parents_with_children = set()
    for b in all_binds:
        if b["fn"] == "inherits":
            _inh_parents_with_children.add(b["parent"])

    fieldless = set()
    for k, v in resolved.items():
        if v.get("fields"):
            continue
        # Explicitly declared empty fields_desc = [] — keep visible, mark clearly
        if v.get("fields_desc_explicit"):
            resolved[k]["_empty_fields"] = True
            continue
        # Fieldless but has inheriting children — keep visible as abstract grouping node
        if k in _inh_parents_with_children:
            resolved[k]["_empty_fields"] = True
            continue
        # Fieldless — check if we can promote it by copying parent's fields
        parent_key = _inh_parent_map.get(k)
        if parent_key and resolved.get(parent_key, {}).get("fields"):
            # Promote: give this class its parent's fields so it renders properly
            resolved[k] = {**v, "fields": list(resolved[parent_key]["fields"])}
        else:
            fieldless.add(k)

    def remap_binds(binds, fieldless_set):
        """Replace any parent or child that is fieldless with its own parent (recursively)."""
        # Build quick parent map from inherits binds
        inh_parent = {}
        for b in binds:
            if b["fn"] == "inherits":
                inh_parent[b["child"]] = b["parent"]

        def ultimate_parent(key, visited=None):
            if visited is None: visited = set()
            if key in visited or key not in fieldless_set: return key
            visited.add(key)
            p = inh_parent.get(key)
            return ultimate_parent(p, visited) if p else key

        new_binds = []
        for b in binds:
            p = b["parent"]
            c = b["child"]
            fn = b["fn"]
            # Drop inherits edges that involve fieldless nodes entirely
            if fn == "inherits" and (p in fieldless_set or c in fieldless_set):
                # Only keep if it becomes a non-trivial edge after remapping
                new_p = ultimate_parent(p)
                new_c = ultimate_parent(c)
                if new_p == new_c or new_c in fieldless_set:
                    continue  # collapsed to nothing
                new_binds.append({**b, "parent": new_p, "child": new_c})
            elif p in fieldless_set or c in fieldless_set:
                new_p = ultimate_parent(p)
                new_c = ultimate_parent(c)
                if new_p == new_c or new_c in fieldless_set or new_p not in resolved:
                    continue
                new_binds.append({**b, "parent": new_p, "child": new_c})
            else:
                new_binds.append(b)
        # Deduplicate
        seen = set()
        deduped = []
        for b in new_binds:
            key = (b["fn"], b["parent"], b["child"])
            if key not in seen:
                seen.add(key)
                deduped.append(b)
        return deduped

    if fieldless:
        all_binds = remap_binds(all_binds, fieldless)
        # Mark fieldless classes as hidden — keep in resolved so packet_class references
        # (embedded PacketField expansions) still work, but flag them so the sidebar
        # and hierarchy don't list them as standalone selectable layers.
        for k in fieldless:
            if k in resolved:
                resolved[k]['_hidden'] = True

    # Build hierarchy only from non-hidden classes
    hier_classes = {k: v for k, v in resolved.items() if not v.get('_hidden')}
    hier_binds   = [b for b in all_binds
                    if b['parent'] in hier_classes and b['child'] in hier_classes]
    hierarchy = build_hierarchy(hier_classes, hier_binds)

    return {
        "classes":   resolved,   # full set including hidden, for packet_class lookups
        "bind_calls": all_binds,
        "hierarchy": hierarchy,
    }


# ──────────────────────────────────────────────────────────────────────────────
# HTML template
# ──────────────────────────────────────────────────────────────────────────────

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Scapy Protocol Visualiser</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
:root {
  --bg:        #f8f9fb;
  --bg2:       #ffffff;
  --bg3:       #f1f3f7;
  --sidebar:   #ffffff;
  --border:    #e2e6ed;
  --border2:   #cbd2db;
  --text:      #1a2030;
  --text-2:    #4a5568;
  --text-3:    #8a96a8;
  --blue:      #2563eb;
  --blue-bg:   #eff6ff;
  --blue-bdr:  #bfdbfe;
  --purple:    #7c3aed;
  --purple-bg: #f5f3ff;
  --purple-bdr:#ddd6fe;
  --amber:     #d97706;
  --amber-bg:  #fffbeb;
  --amber-bdr: #fde68a;
  --green:     #059669;
  --green-bg:  #ecfdf5;
  --green-bdr: #a7f3d0;
  --red:       #dc2626;
  --shadow-sm: 0 1px 3px rgba(0,0,0,.07);
  --shadow:    0 4px 12px rgba(0,0,0,.08);
  --shadow-lg: 0 20px 48px rgba(0,0,0,.14), 0 8px 20px rgba(0,0,0,.08);
  --radius:    6px;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: 'Inter', system-ui, sans-serif;
  background: var(--bg); color: var(--text);
  font-size: 14px; line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
code, .mono { font-family: 'IBM Plex Mono', monospace; }

#shell { display: flex; height: 100vh; overflow: hidden; }

/* ── Sidebar ── */
#sidebar {
  width: 280px; min-width: 200px; flex-shrink: 0;
  background: var(--sidebar); border-right: 1px solid var(--border);
  display: flex; flex-direction: column; overflow: hidden;
}
.sidebar-header {
  padding: 16px 16px 12px; border-bottom: 1px solid var(--border); flex-shrink: 0;
}
.app-title {
  font-size: 16px; font-weight: 600; color: var(--text);
  display: flex; align-items: center; gap: 8px; margin-bottom: 12px;
}
.app-icon {
  width: 24px; height: 24px; background: var(--blue); border-radius: 6px;
  display: flex; align-items: center; justify-content: center;
  color: #fff; font-size: 14px; flex-shrink: 0;
}
.search-wrap { position: relative; }
.search-icon {
  position: absolute; left: 9px; top: 50%;
  transform: translateY(-50%); color: var(--text-3); pointer-events: none;
}
#search {
  width: 100%; background: var(--bg3); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 7px 8px 7px 30px;
  font-family: 'Inter', sans-serif; font-size: 14px; color: var(--text);
  outline: none; transition: border-color .15s, box-shadow .15s;
}
#search:focus {
  border-color: var(--blue); background: #fff;
  box-shadow: 0 0 0 3px rgba(37,99,235,.1);
}
.section-label {
  font-size: 12px; font-weight: 600; text-transform: uppercase;
  letter-spacing: .8px; color: var(--text-3); padding: 12px 16px 4px; flex-shrink: 0;
}
#sidebar-list { overflow-y: auto; flex: 1; padding-bottom: 8px; }

/* ── Tree nodes ── */
.tree-node { }
.tree-item {
  display: flex; align-items: center; gap: 0;
  cursor: pointer; border-left: 2px solid transparent;
  transition: background .1s; position: relative;
}
.tree-item:hover { background: var(--bg3); }
.tree-item.active {
  background: var(--blue-bg); border-left-color: var(--blue);
}
.tree-toggle {
  width: 20px; flex-shrink: 0; display: flex; align-items: center;
  justify-content: center; color: var(--text-3); font-size: 9px;
  padding: 6px 0; user-select: none; transition: transform .15s;
}
.tree-toggle.open { transform: rotate(90deg); }
.tree-toggle.leaf { opacity: 0; pointer-events: none; }
.tree-label {
  flex: 1; padding: 6px 8px 6px 2px; font-size: 14px; color: var(--text-2);
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0;
}
.tree-item.active .tree-label { color: var(--blue); font-weight: 500; }
.bind-pill {
  font-size: 10px; padding: 1px 5px; border-radius: 10px; flex-shrink: 0;
  margin-right: 8px; white-space: nowrap;
  font-family: 'IBM Plex Mono', monospace;
}
.bind-pill.t-bind    { background: #dbeafe; color: #1e40af; }
.bind-pill.t-guess   { background: #fef3c7; color: #92400e; }
.bind-pill.t-pktf    { background: #dcfce7; color: #166534; }
.bind-pill.t-method  { background: #fce7f3; color: #9d174d; }

.tree-children {
  display: none; /* toggled by JS */
}
.tree-children.open { display: block; }

/* indent lines */
.tree-children { border-left: 1px dashed var(--border); margin-left: 16px; }
.tree-section-label {
  font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: .7px;
  color: var(--text-3); padding: 6px 8px 3px 6px; user-select: none;
}

.sidebar-footer {
  border-top: 1px solid var(--border); padding: 10px 16px;
  font-size: 12px; color: var(--text-3); flex-shrink: 0;
}
.sidebar-footer b { color: var(--text-2); }

/* ── Main ── */
#main { flex: 1; overflow-y: auto; overflow-x: hidden; background: var(--bg); min-width: 0; }
#sidebar-resize {
  width: 8px; flex-shrink: 0; cursor: col-resize;
  background: transparent; position: relative; z-index: 100;
  /* The visible stripe is a narrow pseudo-element centred in the hit zone */
}
#sidebar-resize::after {
  content: ''; position: absolute; top: 0; bottom: 0;
  left: 3px; width: 2px;
  background: var(--border); transition: background .15s;
}
#sidebar-resize:hover::after, #sidebar-resize.dragging::after {
  background: var(--blue); width: 3px; left: 2px;
}
#empty-state {
  display: flex; flex-direction: column;
  align-items: center; justify-content: center;
  height: 100%; gap: 10px; color: var(--text-3);
}
.empty-icon {
  width: 52px; height: 52px; border: 2px dashed var(--border2); border-radius: 14px;
  display: flex; align-items: center; justify-content: center;
  font-size: 28px; color: var(--border2); margin-bottom: 4px;
}
#empty-state p { font-size: 14px; }

/* ── Packet view ── */
#packet-view { display: none; padding: 28px 32px 56px; min-width: 0; }
.pkt-crumb {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px; color: var(--text-3); margin-bottom: 6px;
}
.pkt-crumb span { color: var(--text-2); }
.pkt-title-row { display: flex; align-items: baseline; gap: 10px; margin-bottom: 4px; }
.pkt-title { font-size: 20px; font-weight: 600; letter-spacing: -.4px; }
.pkt-badge {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 500;
  padding: 2px 7px; background: var(--bg3);
  border: 1px solid var(--border); border-radius: 4px; color: var(--text-2);
}
.pkt-meta { font-size: 12px; color: var(--text-3); margin-bottom: 28px; }
.pkt-meta b { color: var(--text-2); font-weight: 500; }
.sidebar-controls {
  border-top: 1px solid var(--border); padding: 10px 12px 12px; flex-shrink: 0;
}
.sidebar-controls-label {
  font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .8px;
  color: var(--text-3); margin-bottom: 7px; padding: 0 2px;
}
.sidebar-toggle-btn {
  display: flex; align-items: center; gap: 6px; width: 100%;
  font-size: 12px; font-family: inherit; font-weight: 500; cursor: pointer;
  padding: 5px 9px; border-radius: 5px; border: 1px solid var(--border);
  background: var(--bg2); color: var(--text-2); transition: all .12s; text-align: left;
}
.sidebar-toggle-btn:hover { background: var(--bg3); color: var(--text-1); }
.sidebar-toggle-btn.active { background: #dbeafe; color: #1e40af; border-color: var(--blue-bdr); }
.sidebar-toggle-btn.active .stb-icon { opacity: 1; }
.stb-icon { font-size: 14px; opacity: .5; line-height: 1; }
/* When types are hidden, collapse the .f-type element entirely */
.types-hidden .f-type { display: none !important; }

/* ── Layer block ── */
#layer-stack { display: flex; flex-direction: row; align-items: flex-start; gap: 0; overflow-x: auto; padding-bottom: 16px; }
.layer-block {
  background: var(--bg2); border: 1px solid var(--border);
  border-radius: 10px; overflow: visible; box-shadow: var(--shadow-sm);
  animation: fadeIn .18s ease both;
  position: relative; flex-shrink: 0;
  width: 816px;  /* 4 bytes × 200px + 8px padding each side */
}
/* Layer chain: join borders between groups */
.layer-block-group + .layer-block-group .layer-block { border-left: none; border-radius: 0; }
.layer-block-group:first-child .layer-block  { border-radius: 10px 0 0 10px; }
.layer-block-group:last-child  .layer-block  { border-radius: 0 10px 10px 0; }
.layer-block-group:only-child  .layer-block  { border-radius: 10px; }
@keyframes fadeIn {
  from { opacity: 0; transform: translateX(6px); }
  to   { opacity: 1; transform: translateX(0); }
}
.layer-hdr {
  display: flex; flex-direction: column; gap: 5px;
  padding: 9px 10px 8px; border-bottom: 1px solid var(--border); background: var(--bg3);
}
.layer-title-wrap { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; }
.layer-badge-type {
  font-size: 12px; font-weight: 600; text-transform: uppercase;
  letter-spacing: .6px; color: var(--text-3);
}
.layer-class-tag {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 500;
  color: var(--blue); background: var(--blue-bg); padding: 1px 6px; border-radius: 4px;
}
.layer-bind-tag {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px;
  color: var(--amber); background: var(--amber-bg);
  border: 1px solid var(--amber-bdr); padding: 1px 6px; border-radius: 4px;
}
.layer-file-tag { font-size: 11px; color: var(--text-3); }
.btn-remove {
  font-size: 11px; color: var(--text-3); cursor: pointer; padding: 1px 5px;
  border-radius: 4px; transition: all .12s; border: 1px solid transparent; background: none;
  align-self: flex-end;
}
.btn-remove:hover { background: #fee2e2; border-color: #fca5a5; color: var(--red); }

/* ── Fields bar ── */
.fields-bar {
  display: flex; flex-direction: column;
  padding: 0 8px 8px 8px; background: var(--bg3);
}
.fields-empty {
  padding: 14px 10px; font-size: 12px; color: var(--text-3);
  font-style: italic; text-align: center;
  border: 1px dashed var(--border); border-radius: 6px; margin: 8px 0 0;
}
.fields-ruler {
  display: flex; width: 100%; margin-bottom: 2px;
}
.ruler-tick {
  font-family: 'IBM Plex Mono', monospace; font-size: 8px; font-weight: 600;
  color: var(--text-3); text-align: left; padding: 3px 4px 1px;
  border-left: 1px solid var(--border); box-sizing: border-box;
}
.fields-row {
  display: flex; flex-direction: row; width: 100%;
  position: relative;
}
/* ── Field segments (grid cells) ── */
.field-segment {
  height: 80px; box-sizing: border-box; display: flex; flex-direction: column;
  justify-content: center; padding: 6px 8px; border: 1px solid var(--border);
  background: var(--bg2); position: relative; cursor: default; gap: 2px;
  overflow: hidden; transition: box-shadow .12s, border-color .12s;
}
/* Narrow segments (sub-byte bitfields): reduce padding so content fits */
.field-segment.seg-narrow {
  padding: 3px 2px;
  justify-content: center; align-items: center; text-align: center;
}
.field-segment.seg-narrow .f-name {
  font-size: 12px; text-align: center; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
  background: repeating-linear-gradient(
    -45deg, transparent, transparent 4px,
    var(--border) 4px, var(--border) 5px
  );
  opacity: .35; cursor: default; pointer-events: none;
  border-style: dashed;
}
/* "continues on next row" — small downward notch on the right edge */
.seg-continues::after {
  content: '';
  position: absolute; right: -1px; bottom: 4px;
  width: 0; height: 0;
  border-top: 6px solid transparent;
  border-bottom: 6px solid transparent;
  border-right: 7px solid var(--border2);
  z-index: 3; pointer-events: none;
}
/* "continued from previous row" — small upward notch on the left edge */
.seg-continued::before {
  content: '';
  position: absolute; left: -1px; top: 4px;
  width: 0; height: 0;
  border-top: 6px solid transparent;
  border-bottom: 6px solid transparent;
  border-left: 7px solid var(--border2);
  z-index: 3; pointer-events: none;
}
.f-meta { display: flex; align-items: center; gap: 5px; }
.f-active-val {
  font-family: 'IBM Plex Mono', monospace; font-size: 8.5px; font-weight: 600;
  border-radius: 3px; padding: 1px 5px; overflow: hidden;
  text-overflow: ellipsis; align-self: flex-start; margin-top: 3px;
  max-width: calc(100% - 2px); white-space: normal; word-break: break-word;
}
.t-enum  .f-active-val { background: rgba(37,99,235,.15); color: #1e40af; }
.t-flags .f-active-val { background: rgba(192,38,211,.15); color: #a21caf; }
.t-enum  { border-color: var(--blue-bdr);   background: var(--blue-bg);   cursor: pointer; }
.t-flags { border-color: #f0abfc; background: #fdf2f8; cursor: pointer; }
.t-flen  { border-color: #67e8f9; background: #ecfeff; cursor: pointer; }
.t-flen  .f-name { color: #0e7490; }
.t-flen  .f-icon { color: #0e7490; opacity: .75; }
.t-flen:hover, .t-flen.hovered { border-color: #22d3ee; box-shadow: 0 0 0 2px rgba(34,211,238,.15); filter: brightness(.96); }
.f-len-val { font-size: 9px; padding: 1px 4px; border-radius: 4px; background: rgba(20,184,166,.2); color: #0f766e; margin-top: 2px; }
.t-cond        { border-style: dashed; border-color: #fde047; background: #fefce8; }
.t-cond-parsed { border-style: dashed; border-color: #fb923c; background: #fff7ed; }
.t-var   { border-style: dashed; border-color: #fca5a5; background: #fff1f2; }
.t-var .f-name { color: #b91c1c; }
.t-large { border-style: dashed; border-color: #94a3b8; background: #f1f5f9; }
.t-large .f-name { color: #64748b; }
.t-large .f-size::after { content: "+"; }
.t-pkt   { border-color: var(--green-bdr); background: var(--green-bg); }
.field-segment:hover, .field-segment.hovered { box-shadow: 0 0 0 2px rgba(0,0,0,.08); filter: brightness(.96); }
.t-enum:hover,  .t-enum.hovered  { border-color: var(--blue);   box-shadow: 0 0 0 2px rgba(37,99,235,.15); filter: brightness(.96); }
.t-flags:hover, .t-flags.hovered { border-color: #c026d3; box-shadow: 0 0 0 2px rgba(192,38,211,.15); filter: brightness(.96); }
.t-pkt:hover,   .t-pkt.hovered   { border-color: var(--green);  box-shadow: 0 0 0 2px rgba(5,150,105,.15);  filter: brightness(.96); }
.t-pkt   .f-icon { color: var(--green); opacity: .75; }
.f-name {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 500;
  text-align: left; color: var(--text); line-height: 1.3;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%;
}
.t-enum  .f-name { color: var(--blue);   }
.t-flags .f-name { color: #a21caf; }
.t-cond  .f-name { color: #a16207; }
.t-cond-parsed .f-name { color: #c2410c; }
.t-pkt   .f-name { color: var(--green);  }
.f-type { font-size: 9px; color: var(--text-3); white-space: nowrap; flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
.f-cond-label {
  font-family: 'IBM Plex Mono', monospace; font-size: 8.5px; color: #c2410c;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  opacity: .85; line-height: 1.3; max-width: 100%;
}
.f-size {
  font-size: 9px; font-weight: 500; padding: 0 4px; border-radius: 3px;
  background: var(--bg3); color: var(--text-3); border: 1px solid var(--border);
  line-height: 16px; white-space: nowrap; flex-shrink: 0;
}
.t-enum  .f-size { background: #dbeafe; color: #1d4ed8; border-color: var(--blue-bdr); }
.t-flags .f-size { background: #fae8ff; color: #a21caf; border-color: #f0abfc; }
.f-icon {
  position: absolute; top: 3px; right: 4px; font-size: 8px; opacity: .6; line-height: 1;
}
.t-enum  .f-icon { color: var(--blue);   opacity: .75; }
.t-flags .f-icon { color: #a21caf; opacity: .75; }
.f-icon-auto { opacity: .45; color: #64748b; cursor: default; }
.t-flen .f-icon-auto { color: #0e7490; }
.f-active-val.f-str-val {
  font-family: 'IBM Plex Mono', monospace; font-size: 8px;
  background: #fef9c3; color: #854d0e; border: 1px solid #fde047;
  border-radius: 3px; padding: 1px 4px; max-width: 70%; overflow: hidden;
  text-overflow: ellipsis; white-space: nowrap;
}
.f-active-val.f-len-computed {
  font-family: 'IBM Plex Mono', monospace; font-size: 8px; font-weight: 700;
  background: #ccfbf1; color: #0f766e; border: 1px solid #5eead4;
  border-radius: 3px; padding: 1px 4px;
}

/* ── Sublayer group ── */
/* The group is a flex-column wrapper: condition banner on top, options row below */
.sublayer-group {
  flex-shrink: 0; display: flex; flex-direction: column;
  border: 2px dashed #a5b4fc; border-left: none; border-radius: 0;
  overflow: hidden; animation: fadeIn .18s ease both;
  background: #eef2ff;
}
.sublayer-group-hdr {
  padding: 5px 10px 5px; display: flex; align-items: center; gap: 8px;
  background: #e0e7ff; border-bottom: 2px dashed #a5b4fc; flex-shrink: 0;
}
.sublayer-group-label {
  font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .8px;
  color: #4338ca;
}
.sublayer-group-cond {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 600;
  color: #3730a3; background: #c7d2fe; border: 1px solid #a5b4fc;
  padding: 1px 7px; border-radius: 4px;
}
.sublayer-group-rm {
  font-size: 12px; color: #818cf8; cursor: pointer; padding: 1px 5px; margin-left: auto;
  border-radius: 4px; border: 1px solid transparent; background: none;
}
.sublayer-group-rm:hover { background: #fee2e2; border-color: #fca5a5; color: var(--red); }
/* Options sit side-by-side */
.sublayer-options-row {
  display: flex; flex-direction: row; align-items: stretch;
}
/* Vertical OR divider between options */
.sublayer-group-or {
  display: flex; align-items: center; justify-content: center;
  width: 22px; flex-shrink: 0;
  background: #eef2ff; position: relative;
}
.sublayer-group-or::before {
  content: ''; position: absolute; top: 0; bottom: 0; left: 50%;
  width: 1px; background: #a5b4fc;
}
.sublayer-group-or span {
  font-size: 8px; font-weight: 700; text-transform: uppercase; letter-spacing: .5px;
  color: #6366f1; background: #eef2ff; padding: 2px 0; z-index: 1; position: relative;
  writing-mode: vertical-rl;
}
.sublayer-option {
  width: 816px; flex-shrink: 0; display: flex; flex-direction: column;
  background: var(--bg2);
}
.sublayer-option-hdr {
  display: flex; flex-direction: column;
  background: var(--bg3); border-bottom: 1px solid var(--border); flex-shrink: 0;
}
.sublayer-option-hdr > :first-child {
  display: flex; align-items: center; gap: 6px; padding: 5px 10px 6px; flex-wrap: wrap;
}
.sublayer-option-name-row {
  display: flex; align-items: center; gap: 6px; flex-wrap: wrap; width: 100%;
}
.sublayer-option-name {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 600;
  color: var(--blue); flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.sublayer-option-tag {
  font-size: 9px; padding: 1px 4px; border-radius: 3px; flex-shrink: 0;
}
.sublayer-option-tag.t-guess  { background: #fef3c7; color: #92400e; }
.sublayer-option-tag.t-bind   { background: #dbeafe; color: #1e40af; }
.sublayer-option-tag.t-method { background: #fce7f3; color: #9d174d; }
.sublayer-option-conds {
  display: none; /* badges now inline in name row */
}
.sublayer-cond-badge {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 600; padding: 3px 8px;
  border-radius: 5px; background: #ecfdf5; color: #065f46; border: 1.5px solid #6ee7b7;
  white-space: nowrap; display: inline-flex; align-items: center; gap: 4px;
}
.sublayer-cond-badge .cond-field {
  color: #0f766e; font-weight: 700;
}
.sublayer-cond-badge .cond-op {
  color: #6b7280; font-size: 11px;
}
.sublayer-cond-badge .cond-val {
  color: #1e40af; font-weight: 700;
}
.sublayer-cond-badge.negated {
  background: #fff1f2; color: #991b1b; border-color: #fca5a5;
}
.sublayer-cond-badge.negated .cond-field { color: #be123c; }
.sublayer-cond-badge.negated .cond-op    { color: #9f1239; }
.sublayer-cond-badge.negated .cond-val   { color: #991b1b; }
.sublayer-cond-badge.always {
  background: #f1f5f9; color: #64748b; border-color: #cbd5e1;
  font-style: italic; font-weight: 500;
}

/* ── Layer block group (block + optional bitfield breakout card) ── */
.layer-block-group {
  display: flex; flex-direction: column; align-items: flex-start;
  gap: 8px; flex-shrink: 0;
}
/* Connect groups in the layer chain side-by-side */
#layer-stack { display: flex; flex-direction: row; align-items: flex-start; gap: 0; }

/* ── Bitfield breakout panel ── */
.bitfield-breakout {
  background: var(--bg2); border: 1px solid var(--border);
  border-radius: 10px; box-shadow: var(--shadow-sm);
  padding: 10px 10px 12px;
  width: 816px; box-sizing: border-box;
}
.bitfield-breakout-title {
  font-size: 12px; font-weight: 600; text-transform: uppercase;
  letter-spacing: .6px; color: var(--text-3); margin-bottom: 6px;
  display: flex; align-items: center; gap: 6px;
}
.bitfield-breakout-title::after {
  content: ''; flex: 1; height: 1px; background: var(--border);
}
.bitfield-group {
  margin-bottom: 8px;
}
.bitfield-group:last-child { margin-bottom: 0; }
.bitfield-group-label {
  font-family: 'IBM Plex Mono', monospace; font-size: 9px;
  color: var(--text-3); margin-bottom: 3px;
}
.bitfield-ruler {
  display: flex; width: 100%; position: relative;
}
.bitfield-ruler-ticks {
  display: flex; width: 100%; margin-bottom: 1px;
}
.bitfield-tick {
  font-family: 'IBM Plex Mono', monospace; font-size: 8px; font-weight: 600;
  color: var(--text-3); text-align: left; padding: 1px 2px;
  border-left: 1px solid var(--border); box-sizing: border-box; flex-shrink: 0;
}
.bitfield-row {
  display: flex; width: 100%;
}
.bitfield-cell {
  box-sizing: border-box; height: 56px; display: flex; flex-direction: column;
  justify-content: center; align-items: flex-start; padding: 4px 6px;
  border: 1px solid var(--border); background: var(--bg2);
  overflow: hidden; flex-shrink: 0; gap: 1px;
  position: relative;
}
.bitfield-cell .bf-name {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 500;
  color: var(--text-1); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  max-width: 100%;
}
.bitfield-cell .bf-bits {
  font-size: 8.5px; color: var(--text-3); white-space: nowrap;
}
/* Colour tinting per type — mirrors main grid */
.bitfield-cell.bt-pad   { background: repeating-linear-gradient(-45deg,transparent,transparent 3px,var(--border) 3px,var(--border) 4px); opacity:.3; pointer-events:none; border-style:dashed; }
/* Bitfield cells reuse the same t-* colour classes as main diagram segments */
.bitfield-cell.t-enum  { border-color: var(--blue-bdr);   background: var(--blue-bg); }
.bitfield-cell.t-enum  .bf-name { color: var(--blue); }
.bitfield-cell.t-flags { border-color: #f0abfc; background: #fdf2f8; }
.bitfield-cell.t-flags .bf-name { color: #a21caf; }
.bitfield-cell.t-flen  { border-color: #67e8f9; background: #ecfeff; }
.bitfield-cell.t-flen  .bf-name { color: #0e7490; }
.bitfield-cell.t-cond-parsed { border-color: #fb923c; background: #fff7ed; border-style: dashed; }
.bitfield-cell.t-cond-parsed .bf-name { color: #c2410c; }
.bitfield-cell.t-cond  { border-color: #fde047; background: #fefce8; border-style: dashed; }
.bitfield-cell.t-cond  .bf-name { color: #a16207; }
.bitfield-cell.t-var   { border-color: #fca5a5; background: #fff1f2; border-style: dashed; }
.bitfield-cell.t-var   .bf-name { color: #b91c1c; }
.bitfield-cell.t-pkt   { border-color: var(--green-bdr); background: var(--green-bg); }
.bitfield-cell.t-pkt   .bf-name { color: var(--green); }
.bitfield-cell.hovered  { box-shadow: 0 0 0 2px rgba(99,102,241,.35); border-color: #818cf8; filter: brightness(.94); z-index: 1; }

/* ── Legend ── */
.legend {
  display: flex; flex-wrap: wrap; gap: 10px 18px; margin-top: 22px;
  padding: 13px 16px; background: var(--bg2);
  border: 1px solid var(--border); border-radius: 8px;
}
.leg-item { display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-2); }
.leg-sw { width: 15px; height: 15px; border-radius: 3px; border: 1px solid; flex-shrink: 0; }
.lg-enum  { background: var(--blue-bg);   border-color: var(--blue-bdr); }
.lg-flags { background: #fdf2f8; border-color: #f0abfc; }
.lg-flen  { background: #ecfeff; border-color: #67e8f9; }
.lg-pkt   { background: var(--green-bg);  border-color: var(--green-bdr); }
.lg-cond  { background: #fefce8; border-color: #fde047; border-style: dashed; }
.lg-cond-parsed { background: #fff7ed; border-color: #fb923c; border-style: dashed; }
.lg-var   { background: #fff1f2; border-color: #fca5a5; border-style: dashed; }

/* ── Popup ── */
#popup-overlay {
  display: none; position: fixed; inset: 0;
  background: rgba(15,20,35,.4); backdrop-filter: blur(3px);
  z-index: 200; align-items: center; justify-content: center;
}
#popup-overlay.open { display: flex; }
#popup {
  background: #fff; border: 1px solid var(--border); border-radius: 12px;
  width: 430px; max-width: 94vw; max-height: 82vh;
  display: flex; flex-direction: column;
  box-shadow: var(--shadow-lg); overflow: hidden;
  animation: popIn .16s ease both;
}
@keyframes popIn {
  from { opacity: 0; transform: scale(.96) translateY(5px); }
  to   { opacity: 1; transform: scale(1)   translateY(0); }
}
.popup-hdr {
  display: flex; align-items: flex-start; justify-content: space-between;
  padding: 16px 18px 14px; border-bottom: 1px solid var(--border);
  background: var(--bg3); flex-shrink: 0;
}
#popup-title {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 16px; font-weight: 600; color: var(--text);
}
#popup-subtitle { font-size: 11px; color: var(--text-3); margin-top: 2px; }
#popup-close {
  border: none; background: none; cursor: pointer; color: var(--text-3);
  padding: 2px 5px; border-radius: 4px; font-size: 16px; line-height: 1;
  transition: all .12s; flex-shrink: 0;
}
#popup-close:hover { background: var(--border); color: var(--text); }
#popup-body { overflow-y: auto; flex: 1; padding: 14px 18px; }

.enum-list { list-style: none; }
.enum-item {
  display: flex; align-items: center; gap: 10px;
  padding: 6px 9px; border-radius: 5px; cursor: pointer;
  transition: background .1s; margin-bottom: 1px;
}
.enum-item:hover { background: var(--bg3); }
.enum-item.sel { background: var(--blue-bg); outline: 1px solid var(--blue-bdr); }
.enum-key {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px; color: var(--blue); font-weight: 500; min-width: 62px; flex-shrink: 0;
}
.enum-val { font-size: 14px; color: var(--text); line-height: 1.4; }

.flags-grid { display: flex; flex-wrap: wrap; gap: 5px; }
.flag-chip {
  font-family: 'IBM Plex Mono', monospace; font-size: 12px;
  padding: 4px 9px; border-radius: 20px;
  background: var(--bg3); border: 1px solid var(--border);
  color: var(--text-2); cursor: pointer; transition: all .12s; user-select: none;
}
.flag-chip:hover { border-color: var(--purple-bdr); color: var(--purple); background: var(--purple-bg); }
.flag-chip.on { background: var(--purple-bg); border-color: var(--purple); color: var(--purple); font-weight: 500; }

.sublayer-card {
  margin-top: 12px; padding: 12px 14px;
  background: var(--blue-bg); border: 1px solid var(--blue-bdr); border-radius: 7px;
}
.sublayer-card-ttl {
  font-size: 12px; font-weight: 600; color: var(--blue);
  text-transform: uppercase; letter-spacing: .5px; margin-bottom: 5px;
}
.sublayer-card p { font-size: 14px; color: var(--text-2); line-height: 1.5; }
.sublayer-class { font-family: 'IBM Plex Mono', monospace; font-size: 13px; color: var(--blue); font-weight: 500; margin-top: 4px; }

#popup-footer {
  padding: 12px 18px 14px; border-top: 1px solid var(--border);
  flex-shrink: 0; background: var(--bg3); display: none;
}
#popup-footer.vis { display: block; }
#popup-apply {
  width: 100%; padding: 9px 16px; background: var(--blue); color: #fff;
  border: none; border-radius: 6px;
  font-family: 'Inter', sans-serif; font-size: 14px; font-weight: 600;
  cursor: pointer; letter-spacing: .1px; transition: background .15s, box-shadow .15s;
}
#popup-apply:hover { background: #1d4ed8; box-shadow: 0 2px 8px rgba(37,99,235,.3); }

::-webkit-scrollbar { width: 5px; height: 5px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border2); border-radius: 99px; }
::-webkit-scrollbar-thumb:hover { background: #a0aec0; }
</style>
</head>
<body>
<div id="shell">

<nav id="sidebar">
  <div class="sidebar-header">
    <div class="app-title">
      <div class="app-icon">⬡</div>
      __INPUT_TITLE__
    </div>
    <div class="search-wrap">
      <span class="search-icon">
        <svg width="13" height="13" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2">
          <circle cx="9" cy="9" r="6"/><path d="m15 15 3 3"/>
        </svg>
      </span>
      <input id="search" type="text" placeholder="Filter classes…"
             oninput="filterSidebar(this.value)" autocomplete="off"/>
    </div>
  </div>
  <div class="section-label">Packet Hierarchy</div>
  <div id="sidebar-list"></div>
  <div class="sidebar-footer" id="stats"></div>
  <div class="sidebar-controls">
    <div class="sidebar-controls-label">View Options</div>
    <button id="btn-toggle-types" class="sidebar-toggle-btn" onclick="toggleTypes()" title="Show or hide field class names">
      <span class="stb-icon">⊞</span> Field Types
    </button>
  </div>
</nav>
<div id="sidebar-resize"></div>
<main id="main">
  <div id="empty-state">
    <div class="empty-icon">⬡</div>
    <p>Select a packet class from the sidebar</p>
  </div>
  <div id="packet-view">
    <div class="pkt-crumb">PACKET &nbsp;/&nbsp; <span id="pkt-file-crumb"></span></div>
    <div class="pkt-title-row">
      <div class="pkt-title" id="pkt-display-name"></div>
      <div class="pkt-badge mono" id="pkt-class-name"></div>
    </div>
    <div class="pkt-meta">
      File: <b id="pkt-file"></b>&ensp;·&ensp;Fields: <b id="pkt-fields-count"></b>
    </div>
    <div id="layer-stack"></div>
    <div class="legend">
      <div class="leg-item"><div class="leg-sw lg-enum"></div>Enum (click to inspect)</div>
      <div class="leg-item"><div class="leg-sw lg-flags"></div>Flags (click to inspect)</div>
      <div class="leg-item"><div class="leg-sw lg-flen"></div>Length field (click to set value)</div>
      <div class="leg-item"><div class="leg-sw lg-pkt"></div>Embedded packet (click to expand)</div>
      <div class="leg-item"><div class="leg-sw lg-cond-parsed"></div>Conditional (parsed condition)</div>
      <div class="leg-item"><div class="leg-sw lg-cond"></div>Conditional (unparsed)</div>
      <div class="leg-item"><div class="leg-sw lg-var"></div>Variable-length</div>
    </div>
  </div>
</main>
</div>

<div id="popup-overlay" onclick="maybeClose(event)">
  <div id="popup">
    <div class="popup-hdr">
      <div>
        <div id="popup-title"></div>
        <div id="popup-subtitle"></div>
      </div>
      <button id="popup-close" onclick="closePopup()">✕</button>
    </div>
    <div id="popup-body"></div>
    <div id="popup-footer">
      <button id="popup-apply" onclick="applySubLayer()">Add Sub-Layer →</button>
    </div>
  </div>
</div>

<script>
const DATA = __PROTOCOL_DATA__;
let currentClass  = null;
let currentLayers = [];
let popupState    = null;

// ── Sidebar tree ──────────────────────────────────────────────────────────────
function toHex(v) {
  if (typeof v === 'number' && Number.isInteger(v)) return '0x' + v.toString(16);
  return String(v);
}

function buildTree(nodes, container, depth) {
  nodes.forEach(node => {
    const key = node.key;
    const cls = DATA.classes[key];
    if (!cls) return;

    const hasSublayers    = node.sublayers    && node.sublayers.length > 0;
    const hasChildClasses = node.child_classes && node.child_classes.length > 0;
    const hasChildren = hasSublayers || hasChildClasses;

    const wrapper = document.createElement('div');
    wrapper.className = 'tree-node';

    const item = document.createElement('div');
    item.className = 'tree-item';
    item.dataset.key = key;
    item.style.paddingLeft = (depth * 12 + 4) + 'px';

    const tog = document.createElement('span');
    tog.className = 'tree-toggle' + (hasChildren ? '' : ' leaf');
    tog.textContent = '▶';
    item.appendChild(tog);

    const lbl = document.createElement('span');
    lbl.className = 'tree-label';
    lbl.textContent = cls.display_name || key;
    lbl.title = key;
    item.appendChild(lbl);

    if (node.bind_label) {
      const pill = document.createElement('span');
      const fn = node.bind_fn;
      const isGuess  = fn === 'guess_payload_class';
      const isPkt    = fn === 'packet_field';
      const isMethod = fn === 'method_dispatch';
      pill.className = 'bind-pill ' + (isGuess ? 't-guess' : isPkt ? 't-pktf' : isMethod ? 't-method' : 't-bind');
      pill.textContent = node.bind_label;
      pill.title = fn + ': ' + node.bind_label;
      item.appendChild(pill);
    }

    wrapper.appendChild(item);

    let childContainer = null;
    if (hasChildren) {
      childContainer = document.createElement('div');
      childContainer.className = 'tree-children';

      const childDepthPx = ((depth + 1) * 12 + 4) + 'px';
      if (hasSublayers) {
        const sec = document.createElement('div');
        sec.className = 'tree-section';
        sec.dataset.section = 'sublayers';
        const secLbl = document.createElement('div');
        secLbl.className = 'tree-section-label';
        secLbl.style.paddingLeft = childDepthPx;
        secLbl.textContent = '↳ Sub-layers';
        sec.appendChild(secLbl);
        buildTree(node.sublayers, sec, depth + 1);
        childContainer.appendChild(sec);
      }

      if (hasChildClasses) {
        const sec = document.createElement('div');
        sec.className = 'tree-section';
        sec.dataset.section = 'childclasses';
        const secLbl = document.createElement('div');
        secLbl.className = 'tree-section-label';
        secLbl.style.paddingLeft = childDepthPx;
        secLbl.textContent = '↳ Child classes';
        sec.appendChild(secLbl);
        buildTree(node.child_classes, sec, depth + 1);
        childContainer.appendChild(sec);
      }

      wrapper.appendChild(childContainer);

      tog.addEventListener('click', e => {
        e.stopPropagation();
        const open = childContainer.classList.toggle('open');
        tog.classList.toggle('open', open);
      });
    }

    item.addEventListener('click', () => select(key));
    container.appendChild(wrapper);
  });
}

(function init() {
  const list = document.getElementById('sidebar-list');
  buildTree(DATA.hierarchy, list, 0);

  // Types toggle starts OFF (hidden) — apply the class immediately
  document.getElementById('layer-stack').classList.add('types-hidden');

  const n_bind    = DATA.bind_calls.filter(b => ['bind_layers','bind_top_down'].includes(b.fn)).length;
  const n_guess   = DATA.bind_calls.filter(b => b.fn === 'guess_payload_class').length;
  const n_pktf    = DATA.bind_calls.filter(b => b.fn === 'packet_field').length;
  const n_method  = DATA.bind_calls.filter(b => b.fn === 'method_dispatch').length;
  const n_inherit = DATA.bind_calls.filter(b => b.fn === 'inherits').length;
  document.getElementById('stats').innerHTML =
    `<b>${Object.keys(DATA.classes).length}</b> classes<br>` +
    `<b>${n_bind}</b> bind · <b>${n_guess}</b> guess · <b>${n_pktf}</b> embedded · <b>${n_method}</b> dispatch · <b>${n_inherit}</b> inherit`;
})();

// Build a map from key -> parent key for ancestor lookups
const _parentOf = {};
(function buildParentMap(nodes, parent) {
  nodes.forEach(n => {
    if (parent) _parentOf[n.key] = parent;
    buildParentMap(n.sublayers    || [], n.key);
    buildParentMap(n.child_classes || [], n.key);
  });
})(DATA.hierarchy, null);

function filterSidebar(q) {
  q = q.toLowerCase().trim();
  const list = document.getElementById('sidebar-list');

  // Reset all search state
  list.querySelectorAll('.tree-node').forEach(n => {
    n.style.display = '';
    if (n.dataset.searchOpened) {
      const ch = n.querySelector(':scope > .tree-children');
      if (ch) {
        ch.classList.remove('open');
        const tog = n.querySelector(':scope > .tree-item .tree-toggle');
        if (tog) tog.classList.remove('open');
      }
      delete n.dataset.searchOpened;
    }
  });
  list.querySelectorAll('.tree-section').forEach(s => s.style.display = '');
  if (!q) return;

  // Walk the DOM tree: show a node if it or any descendant matches; hide otherwise
  function nodeMatches(n) {
    const item = n.querySelector(':scope > .tree-item');
    if (!item) return false;
    const key  = item.dataset.key || '';
    const cls  = DATA.classes[key];
    const name = (cls?.display_name || key).toLowerCase();
    return name.includes(q) || key.toLowerCase().includes(q);
  }

  function processNode(n) {
    // Check direct children nodes recursively
    const childNodes = [...n.querySelectorAll(':scope > .tree-children > .tree-node, :scope > .tree-children > .tree-section > .tree-node')];
    let anyChildVisible = false;
    childNodes.forEach(child => {
      if (processNode(child)) anyChildVisible = true;
    });

    const selfMatch = nodeMatches(n);
    const visible   = selfMatch || anyChildVisible;
    n.style.display = visible ? '' : 'none';

    if (visible && anyChildVisible && !selfMatch) {
      // Expand so matches are visible
      const ch = n.querySelector(':scope > .tree-children');
      if (ch && !ch.classList.contains('open')) {
        ch.classList.add('open');
        const tog = n.querySelector(':scope > .tree-item .tree-toggle');
        if (tog) tog.classList.add('open');
        n.dataset.searchOpened = '1';
      }
    }
    return visible;
  }

  list.querySelectorAll(':scope > .tree-node').forEach(processNode);

  // Handle root-level sections
  list.querySelectorAll(':scope > .tree-section').forEach(sec => {
    sec.querySelectorAll(':scope > .tree-node').forEach(processNode);
    const hasVisible = [...sec.querySelectorAll('.tree-node')].some(n => n.style.display !== 'none');
    sec.style.display = hasVisible ? '' : 'none';
  });
}

function select(k) {
  currentClass  = k;
  currentLayers = [{classKey: k, label: 'BASE'}];
  render();
  document.querySelectorAll('.tree-item').forEach(el =>
    el.classList.toggle('active', el.dataset.key === k));
  // Auto-expand parent chain
  ensureVisible(k);
}

function ensureVisible(key) {
  // Walk tree items; when found, open all ancestor tree-children
  const item = document.querySelector(`.tree-item[data-key="${key}"]`);
  if (!item) return;
  let el = item.parentElement; // .tree-node
  while (el) {
    if (el.classList.contains('tree-children')) {
      el.classList.add('open');
      const tog = el.previousElementSibling?.querySelector('.tree-toggle');
      if (tog) tog.classList.add('open');
    }
    el = el.parentElement;
  }
}

// ── Conditional field state & evaluation ─────────────────────────────────────
// Each layer has: activeEnums {fieldName: rawKey} and activeFlags {fieldName: Set<bitName>}
function layerState(idx) {
  if (!currentLayers[idx]._enums)    currentLayers[idx]._enums    = {};
  if (!currentLayers[idx]._flags)    currentLayers[idx]._flags    = {};
  if (!currentLayers[idx]._lens)     currentLayers[idx]._lens     = {};
  if (!currentLayers[idx]._str_vals) currentLayers[idx]._str_vals = {};
  return { enums: currentLayers[idx]._enums, flags: currentLayers[idx]._flags,
           lens:  currentLayers[idx]._lens,  str_vals: currentLayers[idx]._str_vals };
}

// Returns true if the field(s) referenced by a condition clause have been set by the user
function condFieldIsSet(cond, layerIdx) {
  if (!cond) return false;
  const { enums, flags, lens } = layerState(layerIdx);
  switch (cond.type) {
    case 'eq': case 'neq': case 'truthy': case 'falsy':
      return enums[cond.field] !== undefined || lens[cond.field] !== undefined;
    case 'band':
      // Only consider "set" if the lens value is non-zero (zero = all flags cleared = default state)
      return (lens[cond.field] !== undefined && lens[cond.field] !== 0) ||
             (enums[cond.field] !== undefined && enums[cond.field] !== 0);
    case 'flag': case 'nflag':
      return !!(flags[cond.field] && flags[cond.field].size > 0);
    case 'and': case 'or':
      return cond.clauses.some(c => condFieldIsSet(c, layerIdx));
    default: return false;
  }
}

// Strict evaluation — unset fields return false (no default-visible behaviour)
function conditionMetStrict(cond, layerIdx) {
  if (!cond) return true;
  const { enums, flags, lens } = layerState(layerIdx);
  function numVal(field) {
    if (enums[field] !== undefined) return Number(enums[field]);
    if (lens[field]  !== undefined) return Number(lens[field]);
    return undefined;
  }
  if (cond.type === 'eq') {
    const v = numVal(cond.field);
    if (v === undefined) return false;
    return v === Number(cond.value) || String(enums[cond.field]) === String(cond.value);
  }
  if (cond.type === 'neq') {
    const v = numVal(cond.field);
    if (v === undefined) return false;
    return v !== Number(cond.value) && String(enums[cond.field] ?? lens[cond.field]) !== String(cond.value);
  }
  if (cond.type === 'flag')  return !!(flags[cond.field] && flags[cond.field].has(cond.bit));
  if (cond.type === 'nflag') return !(flags[cond.field] && flags[cond.field].has(cond.bit));
  if (cond.type === 'band') {
    const v = numVal(cond.field);
    if (v === undefined) return false;
    return (v & cond.mask) !== 0;
  }
  if (cond.type === 'truthy') { const v = numVal(cond.field); return v !== undefined && v !== 0; }
  if (cond.type === 'falsy')  { const v = numVal(cond.field); return v !== undefined && v === 0; }
  if (cond.type === 'and') return cond.clauses.every(c => conditionMetStrict(c, layerIdx));
  if (cond.type === 'or')  return cond.clauses.some(c => conditionMetStrict(c, layerIdx));
  return true;
}

function conditionMet(cond, layerIdx) {
  const { enums, flags, lens } = layerState(layerIdx);

  // Helper: get numeric value of a field from any state bucket.
  // Returns undefined if the user has NOT yet set this field.
  function numVal(field) {
    if (enums[field] !== undefined) return Number(enums[field]);
    if (lens[field]  !== undefined) return Number(lens[field]);
    return undefined;
  }

  // Default behaviour: if the controlling field hasn't been set by the user,
  // show the conditional field. Only hide it when the user has actively set
  // a value that makes the condition false.
  if (cond.type === 'eq') {
    const v = numVal(cond.field);
    if (v === undefined) return true; // unset → show by default
    return v === Number(cond.value) || String(enums[cond.field]) === String(cond.value);
  }
  if (cond.type === 'neq') {
    const v = numVal(cond.field);
    if (v === undefined) return true; // unset → show by default
    return v !== Number(cond.value) && String(enums[cond.field] ?? lens[cond.field]) !== String(cond.value);
  }
  if (cond.type === 'flag') {
    if (!flags[cond.field]) return true; // no flags set → show by default
    return flags[cond.field].has(cond.bit);
  }
  if (cond.type === 'nflag') {
    if (!flags[cond.field]) return true; // no flags set → nflag defaults true
    return !flags[cond.field].has(cond.bit);
  }
  if (cond.type === 'band') {
    const v = numVal(cond.field);
    if (v === undefined || v === 0) return true; // unset or all-cleared → show by default
    return (v & cond.mask) !== 0;
  }
  if (cond.type === 'truthy') {
    const v = numVal(cond.field);
    if (v === undefined) return true; // unset → show by default
    return v !== 0;
  }
  if (cond.type === 'falsy') {
    const v = numVal(cond.field);
    if (v === undefined) return true; // unset → show by default
    return v === 0;
  }
  if (cond.type === 'and') {
    // If none of the controlling fields have been touched, show by default.
    const anySet = cond.clauses.some(c => condFieldIsSet(c, layerIdx));
    if (!anySet) return true;
    return cond.clauses.every(c => conditionMetStrict(c, layerIdx));
  }
  if (cond.type === 'or') {
    // If none of the controlling fields have been touched, show by default.
    // Once any field is set, evaluate strictly — the field is only visible
    // if at least one clause is actively satisfied.
    const anySet = cond.clauses.some(c => condFieldIsSet(c, layerIdx));
    if (!anySet) return true;
    return cond.clauses.some(c => conditionMetStrict(c, layerIdx));
  }
  return true;
}

// Re-evaluate all conditional cells in a layer bar — full rebuild so layout shifts correctly
function refreshConditionals(layerIdx) {
  rebuildFieldsBar(layerIdx);
  // Update total field count
  const block = document.querySelector('.layer-block[data-layer-idx="' + layerIdx + '"]');
  let total = 0;
  if (block) block.querySelectorAll('.fields-row').forEach(r => {
    if (r.style.display !== 'none') total++;
  });
  document.getElementById('pkt-fields-count').textContent = total;
}

function updateActiveVals(layerIdx) {
  const layer = currentLayers[layerIdx];
  if (!layer || layer.type === 'group') return;
  const state = layerState(layerIdx);
  // Find the block by its data-layer-idx attribute set during render
  const block = document.querySelector(`.layer-block[data-layer-idx="${layerIdx}"]`);
  if (!block) return;
  const cls = DATA.classes[layer.classKey];
  block.querySelectorAll('[data-active-val]').forEach(av => {
    const fname = av.dataset.activeVal;  // may be 'field[i]' for list items
    const enums = state.enums || {};
    const flags = state.flags || {};
    // Base name for looking up enum map (strip [index] suffix if present)
    const baseName = fname.replace(/\[\d+\]$/, '');
    if (fname in enums) {
      const key = enums[fname];
      const field = cls?.fields?.find(f => f.name === baseName);
      const enumMap = field?.enums || {};
      const label = enumMap[key] || enumMap[String(key)] || '';
      const hexKey = isNaN(Number(key)) ? String(key) : toHex(Number(key));
      av.textContent = label ? hexKey + ' · ' + label : hexKey;
      av.style.display = '';
    } else if (fname in flags) {
      const bits = flags[fname];
      if (bits && bits.size > 0) {
        av.textContent = [...bits].join(', ');
        av.style.display = '';
      } else {
        av.style.display = 'none';
      }
    }
  });
  // Update str-val badges
  block.querySelectorAll('[data-str-val]').forEach(av => {
    const fname = av.dataset.strVal;
    const v = state.str_vals?.[fname];
    if (v !== undefined && v !== '') {
      av.textContent = JSON.stringify(v).slice(0, 12);
      av.style.display = '';
    } else {
      av.style.display = 'none';
    }
  });
  // Update len-computed badges (FieldLenField showing byte count or item count)
  block.querySelectorAll('[data-len-computed]').forEach(av => {
    const fname = av.dataset.lenComputed;
    const v = state.lens?.[fname];
    if (v !== undefined) {
      const suffix = av.dataset.lenSuffix || 'B';
      av.textContent = v + suffix;
      av.style.display = '';
    } else {
      av.style.display = 'none';
    }
  });
}

function renderAndRestore() {
  render();
  currentLayers.forEach((layer, idx) => {
    if (layer.type !== 'group') updateActiveVals(idx);
  });
}

// Evaluate a single extraCond entry against layer state
function extraCondMet(d, layerIdx) {
  const { enums, flags } = layerState(layerIdx);
  const field = d.field || '';
  // Handle dotted fields like "Flags.REPLY" — check flags set
  if (field.includes('.')) {
    const [flagField, bit] = field.split('.');
    const active = flags[flagField];
    const has = !!(active && active.has(bit));
    return d.negated ? !has : has;
  }
  if (d.op === 'truthy') {
    const ev = enums[field];
    const met = ev !== undefined ? !!ev : false;
    return d.negated ? !met : met;
  }
  if (d.op === '==') {
    const ev = enums[field];
    if (ev === undefined) return false;
    const met = String(ev) === String(d.value) ||
                (typeof d.value === 'number' && Number(ev) === d.value);
    return d.negated ? !met : met;
  }
  return true;
}

// For a group's options, return only those whose extraConds are all met.
// Returns null if the discriminating fields haven't been set yet.
function resolvedOptions(group, layerIdx) {
  const { enums, flags } = layerState(layerIdx);
  // Collect all fields referenced in any option's extraConds
  const extraFields = new Set();
  group.options.forEach(opt => {
    (opt.extraConds || []).forEach(d => {
      const base = d.field.includes('.') ? d.field.split('.')[0] : d.field;
      extraFields.add(base);
    });
  });
  // If no extraConds at all, group has no discriminators — stay as "possible"
  if (!extraFields.size) return null;
  // If none of the discriminating fields have been set yet, show all as "possible"
  const anyDiscriminatorSet = [...extraFields].some(f => f in enums || f in flags);
  if (!anyDiscriminatorSet) return null;
  // Filter to options whose every extraCond is met
  const met = group.options.filter(opt => {
    if (!opt.extraConds || !opt.extraConds.length) return true;
    return opt.extraConds.every(d => extraCondMet(d, layerIdx));
  });
  // If any specific option (with extraConds) is met, drop fallback options (no extraConds)
  const hasSpecific = met.some(opt => opt.extraConds && opt.extraConds.length);
  return hasSpecific ? met.filter(opt => opt.extraConds && opt.extraConds.length) : met;
}

// ── Render ────────────────────────────────────────────────────────────────────
function render() {
  const cls = DATA.classes[currentClass];
  if (!cls) return;
  document.getElementById('empty-state').style.display  = 'none';
  document.getElementById('packet-view').style.display  = 'block';
  document.getElementById('pkt-display-name').textContent = cls.display_name || currentClass;
  document.getElementById('pkt-class-name').textContent   = currentClass;
  document.getElementById('pkt-file').textContent         = cls.file || '?';
  document.getElementById('pkt-file-crumb').textContent   = cls.file || '?';

  let total = 0;
  const stack = document.getElementById('layer-stack');
  stack.innerHTML = '';

  currentLayers.forEach((layer, idx) => {
    if (layer.type === 'group') {
      // ── Sublayer group: condition banner + options side-by-side ──
      // Determine which options are currently active based on layer state
      const srcIdx = layer.sourceLayerIdx ?? 0;
      const visOptions = resolvedOptions(layer, srcIdx);
      // visOptions===null means no discriminating state set yet — show all as "possible"
      const isPossible = visOptions === null || visOptions.length !== 1;
      const displayOptions = visOptions !== null && visOptions.length > 0 ? visOptions : layer.options;

      const grp = document.createElement('div');
      grp.className = 'sublayer-group';
      grp.style.animationDelay = (idx * 50) + 'ms';

      // Banner
      const ghdr = document.createElement('div');
      ghdr.className = 'sublayer-group-hdr';
      const glabel = document.createElement('span');
      glabel.className = 'sublayer-group-label';
      // "possible sub-layers" only when multiple options remain unresolved
      const isMultiPossible = visOptions === null && layer.options.length > 1;
      if (isMultiPossible) {
        glabel.textContent = 'possible sub-layers';
      } else {
        glabel.textContent = 'sub-layer';
      }
      ghdr.appendChild(glabel);
      if (layer.condLabel) {
        const condBadge = document.createElement('span');
        condBadge.className = 'sublayer-group-cond';
        condBadge.textContent = (isMultiPossible ? 'when ' : '') + layer.condLabel;
        condBadge.title = 'Sub-layer condition';
        ghdr.appendChild(condBadge);
      }
      const rm = document.createElement('button');
      rm.className = 'sublayer-group-rm'; rm.textContent = '✕';
      rm.onclick = () => removeLayer(idx);
      ghdr.appendChild(rm);
      grp.appendChild(ghdr);

      // Horizontal row of options (filtered to only those meeting current conditions)
      const optRow = document.createElement('div');
      optRow.className = 'sublayer-options-row';

      displayOptions.forEach((opt, oi) => {
        if (oi > 0) {
          const orDiv = document.createElement('div');
          orDiv.className = 'sublayer-group-or';
          const orSpan = document.createElement('span');
          orSpan.textContent = 'or';
          orDiv.appendChild(orSpan);
          optRow.appendChild(orDiv);
        }
        const c = DATA.classes[opt.classKey];
        if (!c) return;
        const fields = c.fields || [];

        const option = document.createElement('div');
        option.className = 'sublayer-option';

        const ohdr = document.createElement('div');
        ohdr.className = 'sublayer-option-hdr';
        const oname = document.createElement('span');
        oname.className = 'sublayer-option-name';
        oname.textContent = opt.classKey;
        oname.title = c.display_name || opt.classKey;
        const otag = document.createElement('span');
        otag.className = 'sublayer-option-tag ' +
          (opt.fn === 'guess_payload_class' ? 't-guess' :
           opt.fn === 'method_dispatch'     ? 't-method' : 't-bind');
        otag.textContent = opt.fn === 'guess_payload_class' ? 'guess'
                         : opt.fn === 'method_dispatch'     ? 'dispatch' : 'bind';
        const onameRow = document.createElement('div');
        onameRow.className = 'sublayer-option-name-row';
        onameRow.appendChild(oname);
        if (!isMultiPossible) onameRow.appendChild(otag);
        // Condition badges inline with name
        const makeBadge = (d) => {
          const badge = document.createElement('span');
          badge.className = 'sublayer-cond-badge' + (d.negated ? ' negated' : '');
          if (d.op === 'truthy') {
            const fs = document.createElement('span'); fs.className = 'cond-field'; fs.textContent = d.field;
            const os = document.createElement('span'); os.className = 'cond-op';    os.textContent = d.negated ? 'not set' : 'set';
            badge.appendChild(fs); badge.appendChild(os);
          } else if (d.op === '==') {
            const fs = document.createElement('span'); fs.className = 'cond-field'; fs.textContent = d.field;
            const os = document.createElement('span'); os.className = 'cond-op';    os.textContent = d.negated ? '≠' : '=';
            const vs = document.createElement('span'); vs.className = 'cond-val';   vs.textContent = toHex(d.value);
            badge.appendChild(fs); badge.appendChild(os); badge.appendChild(vs);
          } else {
            badge.textContent = `${d.field} ${d.op} ${d.value ?? ''}`;
          }
          return badge;
        };
        if (opt.extraConds && opt.extraConds.length) {
          opt.extraConds.forEach(d => onameRow.appendChild(makeBadge(d)));
        } else {
          // No extra conditions — always applies when parent condition is met
          const always = document.createElement('span');
          always.className = 'sublayer-cond-badge always';
          always.textContent = 'always';
          always.title = 'Applies whenever the parent condition is met';
          onameRow.appendChild(always);
        }
        ohdr.appendChild(onameRow);
        option.appendChild(ohdr);

        const bar = makeFieldsBar(fields, opt.classKey, idx);
        total += fields.length;
        option.appendChild(bar);
        const bfPanel = makeBitfieldBreakout(fields, opt.classKey, idx);
        if (bfPanel) option.appendChild(bfPanel);
        optRow.appendChild(option);
      });

      grp.appendChild(optRow);
      stack.appendChild(grp);
      return;
    }

    // ── Normal layer block ──
    const c = DATA.classes[layer.classKey];
    if (!c) return;
    const fields = c.fields || [];

    const block = document.createElement('div');
    block.className = 'layer-block';
    block.style.animationDelay = (idx * 50) + 'ms';
    block.dataset.layerIdx = idx;

    const hdr = document.createElement('div');
    hdr.className = 'layer-hdr';
    const titleWrap = document.createElement('div');
    titleWrap.className = 'layer-title-wrap';
    titleWrap.innerHTML =
      `<span class="layer-badge-type">${layer.label}</span>` +
      `<span class="layer-class-tag">${layer.classKey}</span>` +
      (layer.bindLabel ? `<span class="layer-bind-tag">${layer.bindLabel}</span>` : '') +
      (c.file ? `<span class="layer-file-tag">${c.file}</span>` : '');
    hdr.appendChild(titleWrap);
    if (idx > 0) {
      const rm = document.createElement('button');
      rm.className = 'btn-remove';
      rm.textContent = 'Remove ✕';
      rm.onclick = () => removeLayer(idx);
      hdr.appendChild(rm);
    }
    block.appendChild(hdr);

    const bar = makeFieldsBar(fields, layer.classKey, idx);
    total += fields.filter(f => !f.is_conditional || !f.condition || conditionMet(f.condition, idx)).length;
    block.appendChild(bar);

    // Wrap block + optional breakout in a group so they stay visually paired
    const blockGroup = document.createElement('div');
    blockGroup.className = 'layer-block-group';
    blockGroup.dataset.layerIdx = idx;
    blockGroup.appendChild(block);

    const bfPanel = makeBitfieldBreakout(fields, layer.classKey, idx);
    if (bfPanel) blockGroup.appendChild(bfPanel);
    stack.appendChild(blockGroup);
  });

  document.getElementById('pkt-fields-count').textContent = total;
}

function removeLayer(idx) {
  currentLayers.splice(idx, 1);
  renderAndRestore();
}

let _typesVisible = false;
function toggleTypes() {
  _typesVisible = !_typesVisible;
  document.getElementById('layer-stack').classList.toggle('types-hidden', !_typesVisible);
  document.getElementById('btn-toggle-types').classList.toggle('active', _typesVisible);
}

// ── Field grid layout ───────────────────────────────────────────────────────

// Return the active field type string for a MultipleTypeField based on current layer state
function activeMtfType(f, layerIdx) {
  if (!f.mtf_variants || !f.mtf_variants.length) {
    // For ConditionalField: show inner type when condition is actively met, compound label otherwise
    if (f.field_type === 'ConditionalField' && f.inner?.type) {
      if (layerIdx !== undefined && f.condition &&
          condFieldIsSet(f.condition, layerIdx) && conditionMetStrict(f.condition, layerIdx)) {
        return f.inner.type;  // actively met → show as inner type
      }
      return 'ConditionalField(' + f.inner.type + ')';  // not actively met → show compound
    }
    return f.field_type;
  }
  const state = layerState(layerIdx);
  for (const v of f.mtf_variants) {
    if (v.condition && conditionMet(v.condition, layerIdx)) {
      return v.field_type || f.field_type;
    }
  }
  return f.mtf_default_type || f.field_type;
}

function cellCls(f, layerIdx) {
  // For conditional fields whose condition is ACTIVELY met (not just default-visible),
  // style as the inner field type
  if (f.is_conditional && f.condition && layerIdx !== undefined) {
    const activelyMet = condFieldIsSet(f.condition, layerIdx) &&
                        conditionMetStrict(f.condition, layerIdx);
    if (activelyMet) {
      // Promote inner field properties for styling
      const innerType = f.inner?.type || '';
      const effective = {
        enums: f.enums, flags: f.flags,
        field_type: innerType,
        packet_class: f.packet_class,
        packet_classes: f.packet_classes,
        is_variable: f.is_variable,
        inner: null,
        is_conditional: false,
      };
      return cellCls(effective, undefined);
    }
    // Condition not actively met — show as conditional
    return f.condition ? 't-cond-parsed' : 't-cond';
  }
  if (f.enums)                              return 't-enum';
  if (f.flags)                              return 't-flags';
  if (_isLenField(f))                       return 't-flen';
  if (f.is_conditional && f.condition)      return 't-cond-parsed';
  if (f.is_conditional)                     return 't-cond';
  if (f.packet_class && DATA.classes[f.packet_class]) return 't-pkt';
  if ((f.field_type||'').includes('Packet')) return 't-pkt';
  if (f.is_variable)                        return 't-var';
  return '';
}

function _isLenField(f) {
  const ft = f.field_type || '';
  const it = f.inner?.type || '';
  const check = t => t === 'FieldLenField' || t === 'LEFieldLenField' ||
                     t === 'FieldThreeBytesLenField' || t === 'LenField';
  return check(ft) || check(it);
}

// Returns the FieldListField that uses this field as its count_from_field, or null
function _countTarget(f, layerKey) {
  const cls = DATA.classes[layerKey];
  if (!cls) return null;
  return cls.fields.find(ff => ff.count_from_field === f.name) || null;
}

// Returns the is_str_len field whose length_from_field === f.name, or null
function _strTarget(f, layerKey) {
  const cls = DATA.classes[layerKey];
  if (!cls) return null;
  return cls.fields.find(ff => ff.is_str_len && ff.length_from_field === f.name) || null;
}

function _isCountField(f, layerKey) {
  // Any field that is referenced as count_from_field by a FieldListField (or
  // ConditionalField wrapping one) is a count-controlling field — not just FieldLenFields
  return !!_countTarget(f, layerKey);
}

// ROW_BYTES: how many bytes wide a full row is
const ROW_BYTES = 4;        // bytes per grid row
const BYTE_PX  = 200;       // px per byte — must match CSS layer-block width
const FIELD_H  = 64;        // fixed segment height in px

// Compute how many bytes a field occupies (null -> full row)
function fieldBytes(f, lens) {
  if (f.size_bits && f.size_bits % 8 === 0) return f.size_bits / 8;
  if (f.size_bits) return f.size_bits / 8; // sub-byte (rare)
  // FieldListField: count_from_field / divisor × item_size
  if ((f.field_type === 'FieldListField' ||
       (f.field_type === 'ConditionalField' && f.inner?.type === 'FieldListField')) &&
      f.count_from_field && f.item_size_bits) {
    const raw = lens?.[f.count_from_field];
    if (raw !== undefined) {
      const count = Math.floor(raw / (f.count_divisor || 1));
      return count * (f.item_size_bits / 8);
    }
    return 0; // count not set yet → empty list, no space
  }
  // If a len value is known for this field, use it
  if (lens && f.length_from_field && lens[f.length_from_field] !== undefined) {
    const v = lens[f.length_from_field];
    if (v > 0) return v;
    if (v === 0) return 0;
  }
  return ROW_BYTES; // variable/conditional: full row
}

// Rebuild the fields bar for a given layer (e.g. after len values change)
function rebuildFieldsBar(layerIdx) {
  const block = document.querySelector('.layer-block[data-layer-idx="' + layerIdx + '"]');
  if (!block) return;
  const layer = currentLayers[layerIdx];
  if (!layer) return;
  const cls = DATA.classes[layer.classKey];
  if (!cls) return;
  const oldBar = block.querySelector('.fields-bar');
  if (!oldBar) return;
  const newBar = makeFieldsBar(cls.fields, layer.classKey, layerIdx);
  oldBar.replaceWith(newBar);
  // Replace bitfield breakout — it lives as a sibling in .layer-block-group
  const group = block.closest('.layer-block-group') || block.parentElement;
  const oldBfPanel = group.querySelector('.bitfield-breakout');
  const newBfPanel = makeBitfieldBreakout(cls.fields, layer.classKey, layerIdx);
  if (oldBfPanel) oldBfPanel.remove();
  if (newBfPanel) group.appendChild(newBfPanel);
}

// Build a cell segment element for a slice of a field
function makeSegment(f, layerKey, layerIdx, spanBytes, isFirst, isLast, totalBytes) {
  const seg = document.createElement('div');
  seg.className = 'field-segment ' + cellCls(f, layerIdx);
  if (isFirst) seg.classList.add('seg-first');
  if (isLast)  seg.classList.add('seg-last');
  if (!isLast)  seg.classList.add('seg-continues');   // has more on next row
  if (!isFirst) seg.classList.add('seg-continued');   // comes from previous row
  // Sub-byte bitfields get a narrower padding class
  if (f.size_bits && f.size_bits % 8 !== 0) seg.classList.add('seg-narrow');
  seg.dataset.fieldName = f.name || '';
  seg.dataset.fieldKey  = f._fieldKey || f.name || '';  // unique per field instance
  seg.style.width = (spanBytes / ROW_BYTES * 100) + '%';
  seg.style.boxSizing = 'border-box';

  // Only put content in the first segment; others just show the field colour
  if (isFirst) {
    const rawName = String(f.name || '');
    const displayName = f._listItem
      ? rawName + '[' + f._listIndex + ']'
      : (rawName.startsWith('[') || rawName.startsWith('{') ? f.field_type || '?' : rawName);

    // Sub-byte bitfields: show only the bit count — name goes in the breakout panel below
    const isBitSized = f.size_bits && f.size_bits % 8 !== 0;
    const nm = document.createElement('div'); nm.className = 'f-name';
    nm.textContent = isBitSized ? (f.size_bits + 'b') : displayName;
    seg.title = displayName;  // tooltip always shows full name (useful when truncated)
    const meta = document.createElement('div'); meta.className = 'f-meta';
    const tp = document.createElement('div'); tp.className = 'f-type';
    tp.textContent = abbr(activeMtfType(f, layerIdx));
    if (f.mtf_variants) tp.dataset.mtfField = '1';
    const sz = document.createElement('div'); sz.className = 'f-size';
    let szTxt;
    if (f.is_variable && !f.is_str_len) szTxt = 'var';
    else if (totalBytes >= 1)  szTxt = Math.round(totalBytes) + 'B';
    else if (totalBytes > 0)   szTxt = Math.round(totalBytes * 8) + 'b';
    else if (f.is_conditional) szTxt = 'cond';
    else szTxt = '?';
    sz.textContent = szTxt;
    const isEmbedded = !!(f.packet_class && DATA.classes[f.packet_class]);
    if (!isBitSized) meta.appendChild(tp);
    if (!isEmbedded && !isBitSized) meta.appendChild(sz);
    seg.appendChild(nm); seg.appendChild(meta);
    // Condition label for conditional fields with a parsed condition — only when not actively met
    // Skip for StrLenFields: their length_from relationship is shown via the ✎ popup, not a cond label
    if (f.is_conditional && f.condition && !isBitSized && !f.is_str_len) {
      const activelyMet = condFieldIsSet(f.condition, layerIdx) &&
                          conditionMetStrict(f.condition, layerIdx);
      if (!activelyMet) {
        const cl = document.createElement('div'); cl.className = 'f-cond-label';
        cl.textContent = 'if ' + condLabelStr(f.condition);
        cl.title = 'if ' + condLabelStr(f.condition);
        seg.appendChild(cl);
      }
    }
    if ((f.enums || f.flags) && !isBitSized) {
      const av = document.createElement('div'); av.className = 'f-active-val';
      av.style.display = 'none'; av.dataset.activeVal = f.stateKey || f.name;
      seg.appendChild(av);
    }
    // StrLenField: user can enter a string value; length feeds back to the linked FieldLenField
    if (f.is_str_len) {
      const curVal = layerState(layerIdx).str_vals[f.name];
      if (curVal !== undefined) {
        const av = document.createElement('div'); av.className = 'f-active-val f-str-val';
        av.dataset.strVal = f.name;
        av.textContent = JSON.stringify(curVal).slice(0, 12);
        seg.appendChild(av);
      }
      const ic = document.createElement('span'); ic.className = 'f-icon'; ic.textContent = '✎';
      seg.appendChild(ic);
      seg.style.cursor = 'pointer';
      seg.title = f.length_from_field
        ? 'Click to set value — length feeds ' + f.length_from_field
        : 'Click to set string value';
      seg.onclick = () => openStrPopup(f, layerKey, layerIdx);
    }
    // FieldLenField: count-controlling → editable count; str-driven → editable string via str partner; else auto
    if (_isLenField(f)) {
      const cls_len = DATA.classes[layerKey];
      const drivenByThis = cls_len ? cls_len.fields.filter(ff => ff.length_from_field === f.name).map(ff => ff.name) : [];
      const lenOfDirect = f.length_of_field ? [f.length_of_field] : [];
      const allDriven = [...new Set([...lenOfDirect, ...drivenByThis])];
      const countTgt = _countTarget(f, layerKey);
      const strTgt   = !countTgt ? _strTarget(f, layerKey) : null;
      if (countTgt) {
        // Count-controlling field — user sets the count, list expands accordingly
        const curCount = layerState(layerIdx).lens[f.name];
        if (curCount !== undefined) {
          const av = document.createElement('div'); av.className = 'f-active-val f-len-computed';
          av.dataset.lenComputed = f.name; av.dataset.lenSuffix = '×';
          av.textContent = curCount + '×';
          seg.appendChild(av);
        }
        const ic = document.createElement('span'); ic.className = 'f-icon'; ic.textContent = '✎';
        seg.appendChild(ic);
        seg.style.cursor = 'pointer';
        seg.title = 'Click to set count of ' + countTgt.name + ' items';
        seg.onclick = () => openCountPopup(f, layerKey, layerIdx, countTgt);
      } else if (strTgt) {
        // Str-driven length field — clicking edits the string value of the partner field
        const computedLen = layerState(layerIdx).lens[f.name];
        if (computedLen !== undefined) {
          const av = document.createElement('div'); av.className = 'f-active-val f-len-computed';
          av.dataset.lenComputed = f.name;
          av.textContent = computedLen + 'B';
          seg.appendChild(av);
        }
        const ic = document.createElement('span'); ic.className = 'f-icon'; ic.textContent = '✎';
        seg.appendChild(ic);
        seg.style.cursor = 'pointer';
        seg.title = 'Click to set value of ' + strTgt.name + ' (this field will reflect its byte length)';
        seg.onclick = () => openStrPopup(strTgt, layerKey, layerIdx, f.name);
      } else {
        // Pure auto-computed length field
        const computedLen = layerState(layerIdx).lens[f.name];
        if (computedLen !== undefined) {
          const av = document.createElement('div'); av.className = 'f-active-val f-len-computed';
          av.dataset.lenComputed = f.name;
          av.textContent = computedLen + 'B';
          seg.appendChild(av);
        }
        const ic = document.createElement('span'); ic.className = 'f-icon f-icon-auto'; ic.textContent = '⟳';
        seg.appendChild(ic);
        seg.title = allDriven.length
          ? 'Auto-set to the byte length of: ' + allDriven.join(', ')
          : 'Auto-computed by scapy from packet contents';
      }
    }
    // Embedded packet icon
    const embCls = isEmbedded ? f.packet_class : null;
    if (embCls && !_isLenField(f)) {
      const ic = document.createElement('span'); ic.className = 'f-icon'; ic.textContent = '⬡';
      seg.appendChild(ic);
      seg.title = 'Click to expand ' + embCls;
      seg.style.cursor = 'pointer';
      seg.onclick = () => {
        if (!currentLayers.find(l => l.classKey === embCls))
          currentLayers.push({ classKey: embCls, label: 'EMBEDDED', bindLabel: f.name });
        renderAndRestore();
      };
    } else if (!_isLenField(f) && _isCountField(f, layerKey)) {
      // Plain field (e.g. ByteField) acting as count controller for a FieldListField
      const countTgt = _countTarget(f, layerKey);
      const curCount = layerState(layerIdx).lens[f.name];
      if (curCount !== undefined) {
        const av = document.createElement('div'); av.className = 'f-active-val f-len-computed';
        av.dataset.lenComputed = f.name; av.dataset.lenSuffix = '×';
        av.textContent = curCount + '×';
        seg.appendChild(av);
      }
      const ic = document.createElement('span'); ic.className = 'f-icon'; ic.textContent = '✎';
      seg.appendChild(ic);
      seg.style.cursor = 'pointer';
      seg.title = 'Click to set count of ' + countTgt.name + ' items';
      seg.onclick = () => openCountPopup(f, layerKey, layerIdx, countTgt);
    } else if ((f.enums || f.flags) && !_isLenField(f)) {
      const ic = document.createElement('span'); ic.className = 'f-icon';
      ic.textContent = f.enums ? '▾' : '⚑';
      seg.appendChild(ic);
      seg.style.cursor = 'pointer';
      seg.onclick = f.enums
        ? () => openEnumPopup(f, layerKey, layerIdx)
        : () => openFlagsPopup(f, layerKey, layerIdx);
    }
  }

  // Continuation segments (isFirst=false) also need click handlers so any row of a
  // multi-row field opens the popup when clicked
  if (!isFirst) {
    if (f.is_str_len) {
      seg.style.cursor = 'pointer';
      seg.title = f.length_from_field
        ? 'Click to set value — length feeds ' + f.length_from_field
        : 'Click to set string value';
      seg.onclick = () => openStrPopup(f, layerKey, layerIdx);
    } else if (_isLenField(f)) {
      const countTgt2 = _countTarget(f, layerKey);
      const strTgt2   = !countTgt2 ? _strTarget(f, layerKey) : null;
      if (countTgt2) {
        seg.style.cursor = 'pointer';
        seg.title = 'Click to set count of ' + countTgt2.name + ' items';
        seg.onclick = () => openCountPopup(f, layerKey, layerIdx, countTgt2);
      } else if (strTgt2) {
        seg.style.cursor = 'pointer';
        seg.title = 'Click to set value of ' + strTgt2.name;
    } else if (!_isLenField(f) && _isCountField(f, layerKey)) {
      const countTgt2 = _countTarget(f, layerKey);
      seg.style.cursor = 'pointer';
      seg.title = 'Click to set count of ' + countTgt2.name + ' items';
      seg.onclick = () => openCountPopup(f, layerKey, layerIdx, countTgt2);
        seg.onclick = () => openStrPopup(strTgt2, layerKey, layerIdx, f.name);
      } else {
        const cls_len2 = DATA.classes[layerKey];
        const drivenByThis2 = cls_len2 ? cls_len2.fields.filter(ff => ff.length_from_field === f.name).map(ff => ff.name) : [];
        const lenOfDirect2 = f.length_of_field ? [f.length_of_field] : [];
        const allDriven2 = [...new Set([...lenOfDirect2, ...drivenByThis2])];
        seg.title = allDriven2.length
          ? 'Auto-set to the byte length of: ' + allDriven2.join(', ')
          : 'Auto-computed by scapy from packet contents';
      }
    } else if (f.packet_class && DATA.classes[f.packet_class]) {
      const embCls = f.packet_class;
      seg.style.cursor = 'pointer';
      seg.title = 'Click to expand ' + embCls;
      seg.onclick = () => {
        if (!currentLayers.find(l => l.classKey === embCls))
          currentLayers.push({ classKey: embCls, label: 'EMBEDDED', bindLabel: f.name });
        renderAndRestore();
      };
    } else if (f.enums || f.flags) {
      seg.style.cursor = 'pointer';
      seg.onclick = f.enums
        ? () => openEnumPopup(f, layerKey, layerIdx)
        : () => openFlagsPopup(f, layerKey, layerIdx);
    }
  }

  return seg;
}

// Build the complete fields bar using the 4-byte grid layout
function makeFieldsBar(fields, layerKey, layerIdx) {
  const cls = DATA.classes[layerKey];
  // Explicitly declared empty fields_desc = []
  if (cls && cls._empty_fields && (!fields || !fields.length)) {
    const bar = document.createElement('div');
    bar.className = 'fields-bar';
    const empty = document.createElement('div');
    empty.className = 'fields-empty';
    empty.textContent = 'fields_desc = []  — no fields defined';
    bar.appendChild(empty);
    return bar;
  }

  const lens = layerState(layerIdx).lens;

  // On first render, seed lens from each FieldLenField's default value so that
  // FieldListFields (which use count_from_field) know how many items to show.
  fields.forEach(f => {
    if (_isLenField(f) && f.default !== null && f.default !== undefined) {
      const n = parseInt(f.default, 10);
      if (!isNaN(n) && lens[f.name] === undefined) {
        lens[f.name] = n;
      }
    }
  });
  const bar = document.createElement('div');
  bar.className = 'fields-bar';

  // Byte-offset ruler
  const ruler = document.createElement('div');
  ruler.className = 'fields-ruler';
  ruler.style.display = 'flex';
  for (let b = 0; b < ROW_BYTES; b++) {
    const tick = document.createElement('div');
    tick.className = 'ruler-tick';
    tick.style.width = (100 / ROW_BYTES) + '%';
    tick.textContent = b;
    ruler.appendChild(tick);
  }
  bar.appendChild(ruler);

  // Layout algorithm: walk fields, slice them across 4-byte rows
  // segments: [{f, spanBytes, isFirst, isLast, totalBytes, row, colStart}]
  const segments = [];
  let col = 0; // current byte offset within the current row

  fields.forEach((f, fieldIdx) => {
    // Assign a unique fieldKey so duplicate-named fields (e.g. two 'data' fields) hover independently
    if (!f._fieldKey) f = Object.assign({}, f, { _fieldKey: f.name + '@' + fieldIdx });

    // Skip conditional fields whose condition is not met
    if (f.is_conditional) {
      // If condition couldn't be parsed, show by default (yellow dashed = unknown condition)
      // Only hide if condition is parsed AND evaluated as not met
      if (f.condition && !conditionMet(f.condition, layerIdx)) return;
    }

    // Only truly opaque variable-length blob fields (no size, no length ref, no structure)
    // snap to a row boundary. List fields and fields with any length reference flow inline.
    const resolvedBytes = fieldBytes(f, lens);
    const hasKnownSize = !!(f.size_bits) || (f.length_from_field && lens[f.length_from_field] > 0);
    const _blobTypes = new Set(['StrField','XStrField','RawVal','NBTSession']);
    const needsSnap = !hasKnownSize && !f.length_from_field &&
                      _blobTypes.has(f.field_type);
    if (needsSnap && col > 1e-9) {
      // Emit a padding segment to fill the remainder of this row, then reset col
      const padSpace = ROW_BYTES - col;
      segments.push({ f: null, spanBytes: padSpace, isFirst: true, isLast: true,
                      totalBytes: padSpace, colStart: col, isPad: true });
      col = 0;
    }

    // Skip zero-length fields (e.g. len=0)
    if (resolvedBytes === 0) return;

    // FieldListField with known count: expand into N individual item segments
    // Also handles ConditionalField wrapping a FieldListField
    const isListField = f.field_type === 'FieldListField' ||
                        (f.field_type === 'ConditionalField' && f.inner?.type === 'FieldListField');
    if (isListField && f.count_from_field && f.item_size_bits) {
      const rawCount = lens?.[f.count_from_field];
      if (rawCount !== undefined) {
        const count = Math.floor(rawCount / (f.count_divisor || 1));
        const itemBytes = f.item_size_bits / 8;
        // Synthesise a per-item field descriptor for rendering
        const itemF = {
          name: f.name,
          field_type: f.field_type,
          size_bits: f.item_size_bits,
          enums: f.enums, flags: f.flags,
          _listItem: true,
          _listParent: f.name,
        };
        for (let i = 0; i < count; i++) {
          const iF = Object.assign({}, itemF, { _listIndex: i, stateKey: f.name + '[' + i + ']', _fieldKey: f._fieldKey ? f._fieldKey + '[' + i + ']' : f.name + '[' + i + ']' });
          let rem = itemBytes; let isFirst = true;
          while (rem > 1e-9) {
            const space = ROW_BYTES - col;
            const take  = Math.min(rem, space);
            rem -= take;
            const isLast = rem < 1e-9;
            segments.push({ f: iF, spanBytes: take, isFirst, isLast,
                            totalBytes: itemBytes, colStart: col });
            col += take;
            if (col >= ROW_BYTES - 1e-9) col = 0;
            isFirst = false;
          }
        }
        return;
      }
    }

    let remaining = resolvedBytes;
    const total = remaining;
    let isFirst = true;

    while (remaining > 1e-9) {
      const space = ROW_BYTES - col;
      const take  = Math.min(remaining, space);
      remaining  -= take;
      const isLast = remaining < 1e-9;
      segments.push({ f, spanBytes: take, isFirst, isLast, totalBytes: total, colStart: col });
      col += take;
      if (col >= ROW_BYTES - 1e-9) col = 0;
      isFirst = false;
    }
  });

  // If the last row is incomplete, pad it to full width so it renders correctly.
  // Mark it as a trailing pad (invisible) vs a mid-row snap pad (hatched).
  if (col > 1e-9) {
    const padSpace = ROW_BYTES - col;
    segments.push({ f: null, spanBytes: padSpace, isFirst: true, isLast: true,
                    totalBytes: padSpace, colStart: col, isPad: true, isTrailingPad: true });
    col = 0;
  }

  // Group segments into rows (each time colStart resets to 0 after the first, start new row)
  const rows = [];
  let currentRow = [];
  let prevColStart = -1;
  segments.forEach((seg, i) => {
    if (i > 0 && seg.colStart === 0 && !seg.isFirst) {
      // start of a wrap continuation — same row is being continued
      // Actually: a new row starts when colStart is 0 AND the previous seg ended the row
      // We track rows by grouping contiguous segs that share the same row index
    }
    // Simpler: rebuild row grouping by tracking column resets
    currentRow.push(seg);
    if (seg.colStart + seg.spanBytes >= ROW_BYTES - 1e-9) {
      rows.push(currentRow);
      currentRow = [];
    }
  });
  if (currentRow.length) rows.push(currentRow);

  // Render rows — edge indicators for wrapped fields are handled via CSS classes
  // Build a map: lenFieldName → list of variable field names it controls (via length_from_field)
  const controlledByLen = new Map(); // varField.name → lenField.name
  fields.forEach(f => {
    const lfn = f.length_from_field;
    if (lfn) controlledByLen.set(f.name, lfn);
  });

  rows.forEach((rowSegs, ri) => {
    const rowDiv = document.createElement('div');
    rowDiv.className = 'fields-row';

    rowSegs.forEach(seg => {
      if (seg.isPad) {
        const pad = document.createElement('div');
        pad.style.width = (seg.spanBytes / ROW_BYTES * 100) + '%';
        pad.style.boxSizing = 'border-box';
        if (seg.isTrailingPad) {
          // Last-row trailing space — invisible, just holds layout
          pad.style.flexShrink = '0';
        } else {
          // Mid-row snap pad after a variable-length field — show hatching
          pad.className = 'field-segment f-pad';
        }
        rowDiv.appendChild(pad);
        return;
      }
      const segEl = makeSegment(seg.f, layerKey, layerIdx, seg.spanBytes, seg.isFirst, seg.isLast, seg.totalBytes);
      // Tag variable fields driven by a len field (for size badge display)
      if (seg.isFirst && seg.f.length_from_field) {
        segEl.dataset.drivenByLen = seg.f.length_from_field;
        segEl.dataset.baseSize = seg.f.is_conditional ? 'cond' : 'var';
      }
      rowDiv.appendChild(segEl);
    });
    bar.appendChild(rowDiv);
  });

  // Hover: highlight ALL segments of the same field when any one is hovered,
  // and also highlight matching cells in the bitfield breakout panel.
  bar.addEventListener('mouseover', e => {
    const seg = e.target.closest('.field-segment');
    if (!seg) return;
    const key = seg.dataset.fieldKey || seg.dataset.fieldName;
    if (!key) return;
    bar.querySelectorAll('.field-segment[data-field-key="' + key + '"]').forEach(s => s.classList.add('hovered'));
    // Cross-highlight matching bitfield breakout cells — breakout is sibling inside .layer-block-group
    const scope = bar.closest('.layer-block-group, .sublayer-option') || bar.closest('.layer-block');
    if (scope) scope.querySelectorAll('.bitfield-cell[data-field-key="' + key + '"]').forEach(c => c.classList.add('hovered'));
  });
  bar.addEventListener('mouseout', e => {
    const seg = e.target.closest('.field-segment');
    if (!seg) return;
    const key = seg.dataset.fieldKey || seg.dataset.fieldName;
    if (!key) return;
    // Keep highlight if moving to another segment or bitfield cell with the same key
    const related = e.relatedTarget?.closest(
      '.field-segment[data-field-key="' + key + '"], .bitfield-cell[data-field-key="' + key + '"]'
    );
    if (!related) {
      bar.querySelectorAll('.field-segment[data-field-key="' + key + '"]').forEach(s => s.classList.remove('hovered'));
      const scope = bar.closest('.layer-block-group, .sublayer-option') || bar.closest('.layer-block');
      if (scope) scope.querySelectorAll('.bitfield-cell[data-field-key="' + key + '"]').forEach(c => c.classList.remove('hovered'));
    }
  });

  return bar;
}

// ── Bitfield breakout panel ─────────────────────────────────────────────────
// Finds contiguous runs of sub-byte bit fields and renders them as a
// proportional bit-ruler diagram below the main fields bar.

const BIT_FIELD_TYPES = new Set([
  'BitField','BitEnumField','BitLenEnumField','XBitField',
  'FlagsField','MultiFlagsField',
]);

function isBitField(f) {
  // A field is a "bit field" for breakout purposes if it has a size not
  // divisible by 8 OR if it is a FlagsField/BitField with size_bits set.
  const sb = f.size_bits || 0;
  if (!sb) return false;
  return BIT_FIELD_TYPES.has(f.field_type) || (sb % 8 !== 0);
}

function bitfieldCellCls(f, layerIdx) {
  return cellCls(f, layerIdx);
}

function makeBitfieldBreakout(fields, layerKey, layerIdx) {
  // Mirror the main layout: walk fields as makeFieldsBar does, tracking bit
  // position. Group visible bitfields by row AND by contiguous runs — a
  // zero-size hidden/wrapper field (size_bits===0) between bitfields acts as
  // a visual break, splitting them into separate groups.
  const ROW_BITS = ROW_BYTES * 8;
  const lens = layerState(layerIdx).lens;

  // Each group: { entries: [{f, bitsInRow}], rowIdx, totalBits, startBitCol }
  const groups = [];
  let currentGroup = null;   // { entries, rowIdx, bitCount, startBitCol }
  let bitCol = 0;

  function flushGroup() {
    if (currentGroup && currentGroup.entries.length >= 2) {
      const totalBits = currentGroup.entries.reduce((s, e) => s + e.bitsInRow, 0);
      groups.push({ entries: currentGroup.entries, totalBits, rowIdx: currentGroup.rowIdx, startBitCol: currentGroup.startBitCol });
    }
    currentGroup = null;
  }

  fields.forEach((f, fieldIdx) => {
    // Assign same _fieldKey as makeFieldsBar so hover cross-linking works
    if (!f._fieldKey) f = Object.assign({}, f, { _fieldKey: f.name + '@' + fieldIdx });

    // Mirror main bar: skip hidden conditional fields
    if (f.is_conditional) {
      if (f.condition && !conditionMet(f.condition, layerIdx)) return;
    }

    const sb = f.size_bits || 0;

    // Non-bitfield: flush any pending group and advance bitCol by the field's byte size
    if (!isBitField(f)) {
      flushGroup();
      if (sb === 0) {
        // Unknown/variable size — advance by fieldBytes fallback (same as main bar)
        bitCol += fieldBytes(f, lens) * 8;
      } else {
        bitCol += sb;
      }
      return;
    }

    // Bitfield with no size — skip (can't place it)
    if (sb === 0) return;

    // Bitfield: place it, splitting across row boundaries if needed
    let rem = sb;
    let first = true;
    while (rem > 1e-9) {
      const rowIdx = Math.floor(bitCol / ROW_BITS);
      const posInRow = bitCol % ROW_BITS;
      const spaceInRow = ROW_BITS - posInRow;
      const take = Math.min(rem, spaceInRow);

      // If we cross a row boundary, flush and start a new group on the new row
      if (currentGroup !== null && rowIdx !== currentGroup.rowIdx) {
        flushGroup();
      }

      if (first) {
        // Start or continue group on this row
        if (!currentGroup) currentGroup = { entries: [], rowIdx, bitCount: 0, startBitCol: bitCol };
        currentGroup.entries.push({ f, bitsInRow: take });
        currentGroup.bitCount += take;
      }

      bitCol += take;
      rem -= take;
      first = false;
    }
  });
  flushGroup();

  if (!groups.length) return null;

  const panel = document.createElement('div');
  panel.className = 'bitfield-breakout';

  const title = document.createElement('div');
  title.className = 'bitfield-breakout-title';
  title.textContent = 'Bit field detail';
  panel.appendChild(title);

  groups.forEach(({ entries, totalBits, rowIdx, startBitCol }) => {
    // Split this group into 8-bit chunks (one per byte)
    const chunks = [];
    let chunkEntries = [];
    let chunkBits = 0;

    entries.forEach(({ f, bitsInRow }) => {
      let rem = bitsInRow;
      while (rem > 0) {
        const posInChunk = chunkBits % 8;
        const space = 8 - posInChunk;
        const take = Math.min(rem, space);

        chunkEntries.push({ f, bitsInChunk: take });
        chunkBits += take;
        rem -= take;

        if (chunkBits % 8 === 0 && chunkBits > 0) {
          // byteIdx = absolute byte offset from startBitCol
          const byteIdx = Math.floor((startBitCol + chunkBits - 1) / 8);
          chunks.push({ entries: chunkEntries, byteIdx });
          chunkEntries = [];
        }
      }
    });
    // Flush any partial chunk
    if (chunkEntries.length) {
      const byteIdx = Math.floor(startBitCol / 8);
      chunks.push({ entries: chunkEntries, byteIdx });
    }

    chunks.forEach(({ entries: chunkEnts, byteIdx }) => {
      const chunkTotal = chunkEnts.reduce((s, e) => s + e.bitsInChunk, 0);
      if (chunkEnts.length < 2) return; // skip single-field chunks

      const grp = document.createElement('div');
      grp.className = 'bitfield-group';

      const lbl = document.createElement('div');
      lbl.className = 'bitfield-group-label';
      lbl.textContent = `byte ${byteIdx}  (${chunkTotal} bits)`;
      grp.appendChild(lbl);

      // Ticks row — reversed: leftmost tick = highest bit number
      const tickRow = document.createElement('div');
      tickRow.className = 'bitfield-ruler-ticks';
      for (let b = chunkTotal - 1; b >= 0; b--) {
        const tick = document.createElement('div');
        tick.className = 'bitfield-tick';
        tick.style.width = (100 / chunkTotal) + '%';
        tick.textContent = b;
        tickRow.appendChild(tick);
      }
      grp.appendChild(tickRow);

      // Cells row — fields left-to-right as they appear in the protocol
      const cellRow = document.createElement('div');
      cellRow.className = 'bitfield-row';

      chunkEnts.forEach(({ f, bitsInChunk }) => {
        const cell = document.createElement('div');
        cell.className = 'bitfield-cell ' + bitfieldCellCls(f, layerIdx);
        cell.style.width = (bitsInChunk / chunkTotal * 100) + '%';
        cell.dataset.fieldName = f.name;
        cell.dataset.fieldKey  = f._fieldKey || f.name;

        const nm = document.createElement('div');
        nm.className = 'bf-name';
        nm.textContent = f.name;

        const bts = document.createElement('div');
        bts.className = 'bf-bits';
        bts.textContent = bitsInChunk === 1 ? '1 bit' : bitsInChunk + ' bits';
        if (bitsInChunk < (f.size_bits || 0)) bts.textContent += ' (cont.)';

        cell.appendChild(nm);
        cell.appendChild(bts);

        // Full field name tooltip (always — name may be truncated)
        cell.title = f.name;
        // Enum values appended to tooltip
        if (f.enums) {
          const ents = Object.entries(f.enums).slice(0, 8).map(([k,v]) => k + ' = ' + v).join('\n');
          cell.title = f.name + '\n' + ents;
        }

        // Clickable for enum/flags — same popup as main diagram
        if (f.enums || f.flags) {
          cell.style.cursor = 'pointer';
          cell.onclick = f.enums
            ? () => openEnumPopup(f, layerKey, layerIdx)
            : () => openFlagsPopup(f, layerKey, layerIdx);
        }

        cell.addEventListener('mouseenter', () => {
          const fkey = f._fieldKey || f.name;
          document.querySelectorAll('.field-segment[data-field-key="' + fkey + '"]')
            .forEach(s => s.classList.add('hovered'));
          const scope = cell.closest('.layer-block-group, .bitfield-breakout');
          if (scope) scope.querySelectorAll('.bitfield-cell[data-field-key="' + fkey + '"]').forEach(c => c.classList.add('hovered'));
        });
        cell.addEventListener('mouseleave', e => {
          const fkey = f._fieldKey || f.name;
          const related = e.relatedTarget?.closest(
            '.field-segment[data-field-key="' + fkey + '"], .bitfield-cell[data-field-key="' + fkey + '"]'
          );
          if (!related) {
            document.querySelectorAll('.field-segment[data-field-key="' + fkey + '"]')
              .forEach(s => s.classList.remove('hovered'));
            const scope = cell.closest('.layer-block-group, .bitfield-breakout');
            if (scope) scope.querySelectorAll('.bitfield-cell[data-field-key="' + fkey + '"]').forEach(c => c.classList.remove('hovered'));
          }
        });

        cellRow.appendChild(cell);
      });

      grp.appendChild(cellRow);
      panel.appendChild(grp);
    });
  });

  return panel;
}

// Convert a condition dict to a short human-readable string for display in the field cell
function condLabelStr(cond) {
  if (!cond) return '';
  switch (cond.type) {
    case 'eq':      return cond.field + ' = ' + cond.value;
    case 'neq':     return cond.field + ' ≠ ' + cond.value;
    case 'truthy':  return cond.field + ' set';
    case 'falsy':   return cond.field + ' unset';
    case 'flag':    return cond.field + '.' + cond.bit;
    case 'nflag':   return '!' + cond.field + '.' + cond.bit;
    case 'band':    return cond.field + ' & 0x' + cond.mask.toString(16);
    case 'and':     return cond.clauses.map(condLabelStr).join(' & ');
    case 'or':      return cond.clauses.map(condLabelStr).join(' | ');
    default:        return '';
  }
}

function abbr(t) {
  if (!t) return '';
  return t.replace('FieldLen','FLen').replace('PacketList','PktList')
          .replace('PacketLen','PktLen').replace('StrFixedLen','StrFix')
          .replace('Conditional','Cond').replace('Multiple','Multi');
}

// ── Sub-layer lookup (bind_layers + guess_payload_class) ──────────────────────
function sublayersFor(parentClass, fieldName, rawKey) {
  // rawKey is the raw dict key (string of the int/string value)
  const numKey = parseInt(rawKey, 10);
  return DATA.bind_calls
    .filter(b => {
      if (b.parent !== parentClass) return false;
      const conds = b.conditions || {};
      if (!(fieldName in conds)) return false;
      const cv = conds[fieldName];
      return String(cv) === String(rawKey) ||
             (Number.isInteger(cv) && cv === numKey);
    })
    .map(b => ({ child: b.child, fn: b.fn, conditions: b.conditions || {}, condition_detail: b.condition_detail || [] }))
    .filter((x, i, arr) => arr.findIndex(y => y.child === x.child) === i); // dedup by child
}

// ── Enum popup ────────────────────────────────────────────────────────────────
function openEnumPopup(f, layerKey, layerIdx) {
  popupState = { type: 'enum', f, layerKey, layerIdx, sublayers: [] };
  const stateKey = f.stateKey || f.name;
  document.getElementById('popup-title').textContent    = f._listItem ? (f.name + '[' + f._listIndex + ']') : f.name;
  document.getElementById('popup-subtitle').textContent = f.field_type;
  document.getElementById('popup-footer').classList.remove('vis');
  const body = document.getElementById('popup-body');
  body.innerHTML = '';
  const enums = f.enums || {};
  const activeKey = layerState(layerIdx).enums[stateKey];
  if (enums.ref) {
    body.innerHTML = `<p style="color:var(--text-3);font-size:12px;padding:4px 0">
      References external variable: <code>${enums.ref}</code></p>`;
  } else {
    const ul = document.createElement('ul'); ul.className = 'enum-list';
    Object.entries(enums).forEach(([k, v]) => {
      const hexKey = toHex(isNaN(Number(k)) ? k : Number(k));
      const li = document.createElement('li'); li.className = 'enum-item';
      if (String(k) === String(activeKey)) li.classList.add('sel');
      li.innerHTML = `<span class="enum-key">${hexKey}</span><span class="enum-val">${v}</span>`;
      li.onclick = () => pickEnum(li, k, f, layerKey, layerIdx);
      ul.appendChild(li);
    });
    body.appendChild(ul);
  }
  showPopup();
}

function pickEnum(el, key, f, layerKey, layerIdx) {
  const stateKey = f.stateKey || f.name;
  const alreadySelected = String(layerState(layerIdx).enums[stateKey]) === String(key);

  if (alreadySelected) {
    el.classList.remove('sel');
    delete layerState(layerIdx).enums[stateKey];
    popupState.selectedKey = null;
    popupState.sublayers = [];
    popupState.conditionsUsed = {};
    const body = document.getElementById('popup-body');
    const old = body.querySelector('.sublayer-card'); if (old) old.remove();
    document.getElementById('popup-footer').classList.remove('vis');
    refreshConditionals(layerIdx);
    refreshSublayerGroups(layerIdx);
    updateActiveVals(layerIdx);
    return;
  }

  document.querySelectorAll('.enum-item').forEach(i => i.classList.remove('sel'));
  el.classList.add('sel');
  popupState.selectedKey = key;

  layerState(layerIdx).enums[stateKey] = key;
  refreshConditionals(layerIdx);
  refreshSublayerGroups(layerIdx);
  updateActiveVals(layerIdx);

  const body = document.getElementById('popup-body');
  const old = body.querySelector('.sublayer-card'); if (old) old.remove();
  const subs = sublayersFor(layerKey, f.name, key);
  popupState.sublayers = subs;
  popupState.conditionsUsed = {[stateKey]: isNaN(Number(key)) ? key : Number(key)};
  if (subs.length) {
    const card = document.createElement('div'); card.className = 'sublayer-card';
    const hexKey = toHex(isNaN(Number(key)) ? key : Number(key));
    const subHtml = subs.map(s => {
      const tagCls = s.fn === 'guess_payload_class' ? 'style="font-size:9px;background:#fef3c7;color:#92400e;padding:1px 4px;border-radius:3px;margin-left:4px"'
                   : s.fn === 'method_dispatch'     ? 'style="font-size:9px;background:#fce7f3;color:#9d174d;padding:1px 4px;border-radius:3px;margin-left:4px"'
                   : 'style="font-size:9px;background:#dbeafe;color:#1e40af;padding:1px 4px;border-radius:3px;margin-left:4px"';
      const tagTxt = s.fn === 'guess_payload_class' ? 'guess' : s.fn === 'method_dispatch' ? 'dispatch' : 'bind';
      return `<div>${s.child}<span ${tagCls}>${tagTxt}</span></div>`;
    }).join('');
    card.innerHTML = `<div class="sublayer-card-ttl">⬡ ${subs.length} potential sub-layer${subs.length>1?'s':''}</div>
      <p>When <code>${f.name} = ${hexKey}</code>:</p>
      <div class="sublayer-class">${subHtml}</div>`;
    body.appendChild(card);
    document.getElementById('popup-footer').classList.add('vis');
    document.getElementById('popup-apply').textContent =
      subs.length === 1 ? `Add ${subs[0].child} →` : `Add group of ${subs.length} options →`;
  } else {
    document.getElementById('popup-footer').classList.remove('vis');
  }
}

// ── Flags popup ───────────────────────────────────────────────────────────────
function openFlagsPopup(f, layerKey, layerIdx) {
  popupState = { type: 'flags', f, layerKey, layerIdx };
  document.getElementById('popup-title').textContent    = f.name;
  document.getElementById('popup-subtitle').textContent =
    f.field_type + ' · ' + (f.size_bits || '?') + ' bits';
  document.getElementById('popup-footer').classList.remove('vis');
  const body = document.getElementById('popup-body'); body.innerHTML = '';
  const activeBits = layerState(layerIdx).flags[f.name] || new Set();
  const grid = document.createElement('div'); grid.className = 'flags-grid';
  (f.flags || []).forEach((flag, i) => {
    if (!flag || flag === 'res' || flag === null) return;
    const chip = document.createElement('div'); chip.className = 'flag-chip';
    if (activeBits.has(flag)) chip.classList.add('on');
    chip.textContent = `[${1 << i}] ${flag}`;
    chip.onclick = () => {
      chip.classList.toggle('on');
      // Update active flag state
      if (!layerState(layerIdx).flags[f.name]) layerState(layerIdx).flags[f.name] = new Set();
      const bits = layerState(layerIdx).flags[f.name];
      if (chip.classList.contains('on')) bits.add(flag); else bits.delete(flag);
      // Also store numeric value in lens so band/eq conditions can evaluate it
      let numericVal = 0;
      (f.flags || []).forEach((fn, fi) => { if (fn && bits.has(fn)) numericVal |= (1 << fi); });
      layerState(layerIdx).lens[f.name] = numericVal;
      refreshConditionals(layerIdx);
      refreshSublayerGroups(layerIdx);
      updateActiveVals(layerIdx);
    };
    grid.appendChild(chip);
  });
  body.appendChild(grid);
  showPopup();
}

// ── FieldLenField popup ───────────────────────────────────────────────────────
// ── Count-controlling FieldLenField popup ─────────────────────────────────────
function openCountPopup(f, layerKey, layerIdx, countTgt) {
  popupState = { type: 'count', f, layerKey, layerIdx };
  document.getElementById('popup-title').textContent = f.name;
  document.getElementById('popup-subtitle').textContent =
    f.field_type + ' · controls count of ' + countTgt.name;
  document.getElementById('popup-footer').classList.remove('vis');
  const body = document.getElementById('popup-body'); body.innerHTML = '';

  const st = layerState(layerIdx);
  const itemBytes = (countTgt.item_size_bits || 8) / 8;
  const divisor   = countTgt.count_divisor || 1;
  const curRaw    = st.lens[f.name];
  // curRaw is the raw lens value (= count × divisor for divisor>1, or plain count)
  const curCount  = curRaw !== undefined ? Math.floor(curRaw / divisor) : undefined;

  const wrap = document.createElement('div'); wrap.style.cssText = 'padding:8px 0;';

  const lbl = document.createElement('label');
  lbl.style.cssText = 'display:block;font-size:11px;color:var(--text-3);margin-bottom:6px;';
  lbl.textContent = 'Number of ' + countTgt.name + ' items:';

  const inp = document.createElement('input');
  inp.type = 'number'; inp.min = '0'; inp.step = '1';
  inp.value = curCount !== undefined ? curCount : '';
  inp.placeholder = '0';
  inp.style.cssText = 'width:100%;padding:6px 8px;border:1px solid var(--border2);border-radius:6px;'
    + 'font-size:13px;background:var(--bg2);color:var(--text-1);box-sizing:border-box;';

  const info = document.createElement('div');
  info.style.cssText = 'font-size:10px;color:var(--text-3);margin-top:7px;';
  const updateInfo = (n) => {
    if (isNaN(n) || n < 0) { info.textContent = ''; return; }
    const totalBytes = n * itemBytes;
    info.textContent = n + ' × ' + itemBytes + 'B = ' + totalBytes + 'B total'
      + (divisor > 1 ? ' · ' + f.name + ' = ' + (n * divisor) : '');
  };
  updateInfo(curCount);

  const applyCount = (v) => {
    const n = parseInt(v, 10);
    if (!isNaN(n) && n >= 0) {
      // Store raw value (count × divisor so fieldBytes can divide back out)
      st.lens[f.name] = n * divisor;
    } else {
      delete st.lens[f.name];
    }
    updateInfo(n);
    rebuildFieldsBar(layerIdx);
    updateActiveVals(layerIdx);
  };

  inp.addEventListener('input', () => applyCount(inp.value));
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') closePopup(); });

  const clrRow = document.createElement('div'); clrRow.style.cssText = 'margin-top:8px;';
  const clrBtn = document.createElement('button');
  clrBtn.textContent = 'Reset to default';
  clrBtn.style.cssText = 'font-size:11px;padding:3px 8px;border-radius:4px;border:1px solid var(--border);'
    + 'background:var(--bg2);color:var(--text-3);cursor:pointer;';
  clrBtn.onclick = () => {
    const def = parseInt(f.default, 10);
    inp.value = !isNaN(def) ? Math.floor(def / divisor) : '';
    applyCount(inp.value);
  };
  clrRow.appendChild(clrBtn);

  wrap.appendChild(lbl); wrap.appendChild(inp); wrap.appendChild(info); wrap.appendChild(clrRow);
  body.appendChild(wrap);
  showPopup();
  setTimeout(() => { inp.focus(); inp.select(); }, 80);
}

function openStrPopup(f, layerKey, layerIdx, viaLenField) {
  // viaLenField: name of the FieldLenField that delegated to this popup (optional)
  popupState = { type: 'str', f, layerKey, layerIdx };
  document.getElementById('popup-title').textContent =
    viaLenField ? viaLenField : f.name;
  document.getElementById('popup-subtitle').textContent = viaLenField
    ? 'Setting ' + f.name + ' · ' + viaLenField + ' will reflect its byte length'
    : f.field_type + (f.length_from_field ? ' · length → ' + f.length_from_field : '');
  document.getElementById('popup-footer').classList.remove('vis');
  const body = document.getElementById('popup-body'); body.innerHTML = '';

  const st = layerState(layerIdx);
  const curVal = st.str_vals[f.name] !== undefined ? st.str_vals[f.name] : '';

  const wrap = document.createElement('div');
  wrap.style.cssText = 'padding:8px 0;';

  // When opened via a len field, add a clear banner explaining what's happening
  if (viaLenField) {
    const banner = document.createElement('div');
    banner.style.cssText = 'font-size:11px;background:var(--bg3);border:1px solid var(--border);'
      + 'border-radius:6px;padding:7px 10px;margin-bottom:10px;color:var(--text-2);line-height:1.5;';
    banner.innerHTML = 'Value of <code style="background:var(--bg2);padding:1px 4px;border-radius:3px">'
      + f.name + '</code> — <code style="background:var(--bg2);padding:1px 4px;border-radius:3px">'
      + viaLenField + '</code> will be set to its byte length automatically.';
    wrap.appendChild(banner);
  }

  const lbl = document.createElement('label');
  lbl.style.cssText = 'display:block;font-size:11px;color:var(--text-3);margin-bottom:6px;';
  lbl.textContent = 'String value' + (viaLenField ? ' of ' + f.name : '') + ':';

  const inp = document.createElement('input');
  inp.type = 'text';
  inp.value = curVal;
  inp.placeholder = 'Enter value…';
  inp.style.cssText = 'width:100%;padding:6px 8px;border:1px solid var(--border2);border-radius:6px;font-size:13px;background:var(--bg2);color:var(--text-1);box-sizing:border-box;font-family:IBM Plex Mono,monospace;';

  const info = document.createElement('div');
  info.style.cssText = 'font-size:10px;color:var(--text-3);margin-top:7px;';
  const lenRef = f.length_from_field || viaLenField;
  const updateInfo = (v) => {
    const bytes = new TextEncoder().encode(v).length;
    info.textContent = bytes + ' byte' + (bytes !== 1 ? 's' : '') +
      (lenRef ? ' → ' + lenRef + ' = ' + bytes : '');
  };
  updateInfo(curVal);

  const applyStr = (v) => {
    const bytes = new TextEncoder().encode(v).length;
    if (v === '') {
      delete st.str_vals[f.name];
      if (f.length_from_field) delete st.lens[f.length_from_field];
    } else {
      st.str_vals[f.name] = v;
      if (f.length_from_field) st.lens[f.length_from_field] = bytes;
    }
    updateInfo(v);
    rebuildFieldsBar(layerIdx);
    updateActiveVals(layerIdx);
  };

  inp.addEventListener('input', () => { applyStr(inp.value); });
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') closePopup(); });

  // Clear button
  const clrRow = document.createElement('div');
  clrRow.style.cssText = 'margin-top:8px;';
  const clrBtn = document.createElement('button');
  clrBtn.textContent = 'Clear value';
  clrBtn.style.cssText = 'font-size:11px;padding:3px 8px;border-radius:4px;border:1px solid var(--border);background:var(--bg2);color:var(--text-3);cursor:pointer;';
  clrBtn.onclick = () => { inp.value = ''; applyStr(''); };
  clrRow.appendChild(clrBtn);

  wrap.appendChild(lbl); wrap.appendChild(inp); wrap.appendChild(info); wrap.appendChild(clrRow);
  body.appendChild(wrap);
  showPopup();
  setTimeout(() => { inp.focus(); inp.select(); }, 80);
}

function condLabel(conds) {
  if (!conds || !Object.keys(conds).length) return null;
  return Object.entries(conds).map(([k,v]) =>
    `${k}=${typeof v === 'number' ? toHex(v) : v}`
  ).join(' · ');
}

function applySubLayer() {
  if (!popupState?.sublayers?.length) return;
  const ps = popupState;
  // Build a group entry: {type:'group', condLabel, options:[{classKey, fn}, ...]}
  const group = {
    type: 'group',
    condLabel: condLabel(ps.conditionsUsed || {}),
    conditionsUsed: ps.conditionsUsed || {},   // {fieldName: value} — checked on state change
    sourceLayerIdx: ps.layerIdx,               // which layer's state this condition is against
    options: ps.sublayers.map(s => ({
      classKey: s.child,
      fn: s.fn,
      extraConds: (s.condition_detail || []).filter(d => {
        const isPrimary = d.field === (ps.f?.name) && !d.negated;
        const isNegCmd  = d.op === '==' && d.negated;
        return !isPrimary && !isNegCmd;
      }),
    })),
  };
  const newKeys = new Set(group.options.map(o => o.classKey));
  // Don't add if: (a) exact duplicate, or (b) an existing group from the same source layer
  // already contains all of this group's options as a subset — resolvedOptions will narrow it
  const absorbed = currentLayers.some(l => {
    if (l.type !== 'group') return false;
    if (l.sourceLayerIdx !== group.sourceLayerIdx) return false;
    const existingKeys = new Set(l.options.map(o => o.classKey));
    return [...newKeys].every(k => existingKeys.has(k));
  });
  if (!absorbed) currentLayers.push(group);
  closePopup();
  renderAndRestore();
}

// Remove sublayer groups whose triggering conditions are no longer met,
// and re-render so option filtering (resolvedOptions) updates for remaining groups
function refreshSublayerGroups(layerIdx) {
  const before = currentLayers.length;
  currentLayers = currentLayers.filter(layer => {
    if (layer.type !== 'group') return true;
    if (layer.sourceLayerIdx !== layerIdx) return true;
    const cu = layer.conditionsUsed;
    if (!cu || !Object.keys(cu).length) return true;
    const { enums } = layerState(layerIdx);
    return Object.entries(cu).every(([field, value]) => {
      const active = enums[field];
      if (active === undefined) return false;
      return String(active) === String(value) ||
             (typeof value === 'number' && Number(active) === value);
    });
  });
  // Always re-render if there are any groups from this layer — resolvedOptions
  // filters visible options based on live state even when the group stays
  const hasGroups = currentLayers.some(l => l.type === 'group' && l.sourceLayerIdx === layerIdx);
  if (currentLayers.length !== before || hasGroups) renderAndRestore();
}

function showPopup()  { document.getElementById('popup-overlay').classList.add('open'); }
function closePopup() { document.getElementById('popup-overlay').classList.remove('open'); popupState = null; }
function maybeClose(e) { if (e.target === document.getElementById('popup-overlay')) closePopup(); }
document.addEventListener('keydown', e => { if (e.key === 'Escape') closePopup(); });

// ── Sidebar resize ─────────────────────────────────────────────────
(function() {
  const handle  = document.getElementById('sidebar-resize');
  const sidebar = document.getElementById('sidebar');
  let dragging = false, startX = 0, startW = 0;
  handle.addEventListener('mousedown', e => {
    dragging = true; startX = e.clientX; startW = sidebar.offsetWidth;
    handle.classList.add('dragging');
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    e.preventDefault();
  });
  document.addEventListener('mousemove', e => {
    if (!dragging) return;
    const w = Math.max(160, Math.min(600, startW + e.clientX - startX));
    sidebar.style.width = w + 'px';
  });
  document.addEventListener('mouseup', () => {
    if (!dragging) return;
    dragging = false; handle.classList.remove('dragging');
    document.body.style.cursor = ''; document.body.style.userSelect = '';
  });
})();
</script>
</body>
</html>
"""


def generate_html(data: dict, title: str = "Scapy Visualiser") -> str:
    def clean(obj):
        if isinstance(obj, dict):  return {k: clean(v) for k, v in obj.items()}
        if isinstance(obj, list):  return [clean(v) for v in obj]
        if isinstance(obj, (str, int, float, bool)) or obj is None: return obj
        return str(obj)
    json_str = json.dumps(clean(data), ensure_ascii=False, separators=(',', ':'))
    import html as _html
    return (HTML_TEMPLATE
            .replace("__PROTOCOL_DATA__", json_str)
            .replace("__INPUT_TITLE__", _html.escape(title)))


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="Generate a self-contained HTML visualiser from scapy .py files.")
    ap.add_argument("input", help="Directory or single .py file")
    ap.add_argument("-o", "--output", default=None,
                    help="Output HTML path (default: <input_stem>_visualised.html)")
    args = ap.parse_args()

    inp = Path(args.input)

    # Auto-generate output filename from the input name
    if args.output:
        out = Path(args.output)
    elif inp.is_dir():
        out = inp / (inp.name + "_visualised.html")
    else:
        out = inp.with_name(inp.stem + "_visualised.html")

    if inp.is_dir():
        data = parse_project(str(inp))
    elif inp.is_file() and inp.suffix == ".py":
        # Route single-file through parse_project for full filtering & hierarchy
        data = parse_project(str(inp))
    else:
        print(f"Error: {inp} is not a directory or .py file.", file=sys.stderr)
        sys.exit(1)

    n_cls   = len(data["classes"])
    n_b     = sum(1 for b in data["bind_calls"] if b["fn"] != "guess_payload_class")
    n_g     = sum(1 for b in data["bind_calls"] if b["fn"] == "guess_payload_class")
    print(f"Extracted {n_cls} classes, {n_b} bind_layers, {n_g} guess_payload_class branches.",
          file=sys.stderr)
    out.write_text(generate_html(data, title=inp.name), encoding="utf-8")
    print(f"✓  {out.resolve()}", file=sys.stderr)
    print(str(out.resolve()))


if __name__ == "__main__":
    main()

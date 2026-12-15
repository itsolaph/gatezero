"""Pure XOR-And Graph (XAG) intermediate representation, metrics, simulation, and canonical WL hashing.

Literal encoding (AIGER-style unsigned integers, zero -0 ambiguity):
  0 -> CONST_0
  1 -> CONST_1
  For primary input i in 0 .. num_inputs - 1:
    wire_id = i + 1
    positive literal = 2 * wire_id       (even)
    inverted literal = 2 * wire_id + 1   (odd)
  For gate index g in 0 .. len(gates) - 1:
    wire_id = num_inputs + 1 + g
    positive literal = 2 * wire_id
    inverted literal = 2 * wire_id + 1

Topological invariant (acyclic by construction in O(|V|)):
  Gate g (wire_id = num_inputs + 1 + g) may ONLY reference literals whose wire_id < num_inputs + 1 + g.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal as TypingLiteral

from pydantic import BaseModel, Field, model_validator

GateOp = TypingLiteral["AND", "XOR"]

MAX_INPUTS = 128
MAX_OUTPUTS = 64
MAX_GATES = 4096


def lit_wire(lit: int) -> int:
    return lit >> 1


def lit_is_neg(lit: int) -> bool:
    return bool(lit & 1)


def lit_neg(lit: int) -> int:
    return lit ^ 1


def input_lit(idx: int, negated: bool = False) -> int:
    return (2 * (idx + 1)) ^ (1 if negated else 0)


def gate_lit(num_inputs: int, gate_idx: int, negated: bool = False) -> int:
    return (2 * (num_inputs + 1 + gate_idx)) ^ (1 if negated else 0)


class XAGGate(BaseModel):
    """One 2-input AND or XOR gate over unsigned AIGER-style literals."""

    op: GateOp
    a: int = Field(ge=0)
    b: int = Field(ge=0)


class XAGCircuit(BaseModel):
    """Acyclic, strictly topological XOR-And Graph (data-only, never executed as code)."""

    num_inputs: int = Field(ge=1, le=MAX_INPUTS)
    gates: list[XAGGate] = Field(default_factory=list, max_length=MAX_GATES)
    outputs: list[int] = Field(min_length=1, max_length=MAX_OUTPUTS)

    @model_validator(mode="after")
    def _validate_topology(self) -> "XAGCircuit":
        if len(self.gates) > MAX_GATES:
            raise ValueError(f"gate count {len(self.gates)} exceeds cap {MAX_GATES}")
        for g_idx, gate in enumerate(self.gates):
            my_wire = self.num_inputs + 1 + g_idx
            max_allowed_lit = 2 * my_wire - 1
            if gate.a < 0 or gate.a > max_allowed_lit:
                raise ValueError(
                    f"gate {g_idx} input a={gate.a} out of topological range [0, {max_allowed_lit}]"
                )
            if gate.b < 0 or gate.b > max_allowed_lit:
                raise ValueError(
                    f"gate {g_idx} input b={gate.b} out of topological range [0, {max_allowed_lit}]"
                )
        max_out_lit = 2 * (self.num_inputs + len(self.gates)) + 1
        for o_idx, olit in enumerate(self.outputs):
            if olit < 0 or olit > max_out_lit:
                raise ValueError(
                    f"output {o_idx} literal {olit} out of range [0, {max_out_lit}]"
                )
        return self

    def canonical_bytes(self) -> bytes:
        """Deterministic compact JSON encoding for hashing and commit-reveal."""
        payload = {
            "n": self.num_inputs,
            "g": [[g.op, g.a, g.b] for g in self.gates],
            "o": self.outputs,
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


@dataclass(frozen=True)
class CircuitMetrics:
    """Exact deterministic FHE/MPC complexity metrics over live reachable gates."""

    and_depth: int
    and_count: int
    xor_count: int
    live_gates: int
    total_gates: int

    def as_dict(self) -> dict[str, int]:
        return {
            "and_depth": self.and_depth,
            "and_count": self.and_count,
            "xor_count": self.xor_count,
            "live_gates": self.live_gates,
            "total_gates": self.total_gates,
        }


def live_gate_mask(circuit: XAGCircuit) -> list[bool]:
    """Return boolean mask of gates reachable from outputs in O(|V|)."""
    n_in = circuit.num_inputs
    n_g = len(circuit.gates)
    live = [False] * n_g
    stack: list[int] = []

    for olit in circuit.outputs:
        w = lit_wire(olit)
        if w > n_in:
            g_idx = w - n_in - 1
            if not live[g_idx]:
                live[g_idx] = True
                stack.append(g_idx)

    while stack:
        g_idx = stack.pop()
        gate = circuit.gates[g_idx]
        for lit in (gate.a, gate.b):
            w = lit_wire(lit)
            if w > n_in:
                child = w - n_in - 1
                if not live[child]:
                    live[child] = True
                    stack.append(child)

    return live


def prune_dead_gates(circuit: XAGCircuit) -> XAGCircuit:
    """Remove unreachable gates and compact wire IDs while preserving exact semantics."""
    live = live_gate_mask(circuit)
    if all(live):
        return circuit

    n_in = circuit.num_inputs
    old_to_new_wire: dict[int, int] = {w: w for w in range(n_in + 1)}
    new_gates: list[XAGGate] = []

    def remap_lit(lit: int) -> int:
        w = lit_wire(lit)
        nw = old_to_new_wire[w]
        return (2 * nw) ^ (lit & 1)

    for g_idx, gate in enumerate(circuit.gates):
        if not live[g_idx]:
            continue
        old_wire = n_in + 1 + g_idx
        new_wire = n_in + 1 + len(new_gates)
        old_to_new_wire[old_wire] = new_wire
        new_gates.append(XAGGate(op=gate.op, a=remap_lit(gate.a), b=remap_lit(gate.b)))

    new_outputs = [remap_lit(olit) for olit in circuit.outputs]
    return XAGCircuit(num_inputs=n_in, gates=new_gates, outputs=new_outputs)


def evaluate_metrics(circuit: XAGCircuit) -> CircuitMetrics:
    """Exact deterministic O(|V|) FHE multiplicative depth & complexity computation.

    In FHE/MPC (TFHE, Concrete, CKKS/BGV Boolean, Garbled Circuits / GMW):
      - CONST, primary inputs, NOT, and XOR add 0 multiplicative depth and 0 AND gates.
      - Each AND gate adds +1 multiplicative depth along its longest path and +1 AND gate.
    Dead/unreachable gates are excluded from live metrics, while total_gates is still recorded.
    """
    n_in = circuit.num_inputs
    live = live_gate_mask(circuit)

    # depth[wire_id] = max number of AND gates on any path from primary inputs to wire_id
    depth = [0] * (n_in + 1 + len(circuit.gates))
    and_count = 0
    xor_count = 0

    for g_idx, gate in enumerate(circuit.gates):
        w = n_in + 1 + g_idx
        da = depth[lit_wire(gate.a)]
        db = depth[lit_wire(gate.b)]
        if gate.op == "AND":
            depth[w] = max(da, db) + 1
            if live[g_idx]:
                and_count += 1
        else:
            depth[w] = max(da, db)
            if live[g_idx]:
                xor_count += 1

    and_depth = max((depth[lit_wire(olit)] for olit in circuit.outputs), default=0)
    return CircuitMetrics(
        and_depth=and_depth,
        and_count=and_count,
        xor_count=xor_count,
        live_gates=and_count + xor_count,
        total_gates=len(circuit.gates),
    )


def structural_hash(circuit: XAGCircuit) -> str:
    """Canonical structural fingerprint invariant to wire relabeling, dead gates, operand swaps,
    arbitrary XOR re-association/cancellation (`(y ^ x) ^ x`), and complementary AND polarities
    (`AND(a, !b) ^ a == AND(a, b)`).

    Defeats syntactic and XOR-cone/AND-polarity Sybil obfuscation without claiming universal
    NP-hard semantic equivalence. Uses bitset-backed GF(2) linear-cone flattening + positive-polarity
    AND canonicalization, then hashes canonical output forms via blake2b.
    """
    n_in = circuit.num_inputs

    def _h(tag: str) -> str:
        return hashlib.blake2b(tag.encode("ascii"), digest_size=16).hexdigest()

    # Map each unique positive atomic term (IN:i or canonical positive AND) to a compact bit index
    bit_to_label: list[str] = []
    label_to_bit: dict[str, int] = {}

    def intern_atom(lbl: str) -> int:
        idx = label_to_bit.get(lbl)
        if idx is None:
            idx = len(bit_to_label)
            label_to_bit[lbl] = idx
            bit_to_label.append(lbl)
        return idx

    lin_label_cache: dict[int, str] = {}

    def mask_to_label(mask: int) -> str:
        cached = lin_label_cache.get(mask)
        if cached is not None:
            return cached
        # Single bit fast path
        if mask & (mask - 1) == 0:
            lbl = bit_to_label[mask.bit_length() - 1]
            lin_label_cache[mask] = lbl
            return lbl
        labels: list[str] = []
        m = mask
        while m:
            lsb = m & -m
            labels.append(bit_to_label[lsb.bit_length() - 1])
            m ^= lsb
        labels.sort()
        lbl = _h("LIN:" + "|".join(labels))
        lin_label_cache[mask] = lbl
        return lbl

    # Each wire is represented as (const_bit, positive_atom_bitset)
    wire_const: list[int] = [0]
    wire_mask: list[int] = [0]
    for i in range(n_in):
        b_idx = intern_atom(_h(f"IN:{i}"))
        wire_const.append(0)
        wire_mask.append(1 << b_idx)

    def lit_form(lit: int) -> tuple[int, int]:
        w = lit_wire(lit)
        return wire_const[w] ^ (lit & 1), wire_mask[w]

    for gate in circuit.gates:
        ca, ma = lit_form(gate.a)
        cb, mb = lit_form(gate.b)
        if gate.op == "XOR":
            wire_const.append(ca ^ cb)
            wire_mask.append(ma ^ mb)
        else:
            if ma == 0:
                if ca == 0:
                    wire_const.append(0)
                    wire_mask.append(0)
                else:
                    wire_const.append(cb)
                    wire_mask.append(mb)
            elif mb == 0:
                if cb == 0:
                    wire_const.append(0)
                    wire_mask.append(0)
                else:
                    wire_const.append(ca)
                    wire_mask.append(ma)
            elif ma == mb:
                # (s ^ ca) & (s ^ cb) == (1 ^ ca ^ cb) * s ^ (ca & cb)
                wire_const.append(ca & cb)
                wire_mask.append(ma if (1 ^ ca ^ cb) else 0)
            else:
                # Canonicalize polarity: (ma ^ ca) & (mb ^ cb) == (ma & mb) ^ (cb*ma) ^ (ca*mb) ^ (ca&cb)
                la = mask_to_label(ma)
                lb = mask_to_label(mb)
                pair = (la, lb) if la <= lb else (lb, la)
                p_bit = intern_atom(_h(f"AND:{pair[0]}:{pair[1]}"))
                res_mask = 1 << p_bit
                if cb:
                    res_mask ^= ma
                if ca:
                    res_mask ^= mb
                wire_const.append(ca & cb)
                wire_mask.append(res_mask)

    out_labels: list[str] = []
    for olit in circuit.outputs:
        co, mo = lit_form(olit)
        body = "ZERO" if mo == 0 else mask_to_label(mo)
        out_labels.append(_h(f"OUT:{co}:{body}"))

    return hashlib.blake2b(
        f"XAG2:{n_in}:".encode("ascii") + "|".join(out_labels).encode("ascii"),
        digest_size=20,
    ).hexdigest()


def simulate_word64(circuit: XAGCircuit, input_words: list[int], mask: int = (1 << 64) - 1) -> list[int]:
    """Bit-parallel 64-vector simulation in pure Python (handles arbitrary width via mask)."""
    if len(input_words) != circuit.num_inputs:
        raise ValueError(f"expected {circuit.num_inputs} input words, got {len(input_words)}")

    wires = [0] * (circuit.num_inputs + 1 + len(circuit.gates))
    wires[0] = 0
    for i, wval in enumerate(input_words):
        wires[i + 1] = wval & mask

    for g_idx, gate in enumerate(circuit.gates):
        va = wires[lit_wire(gate.a)]
        if gate.a & 1:
            va = (~va) & mask
        vb = wires[lit_wire(gate.b)]
        if gate.b & 1:
            vb = (~vb) & mask
        w = circuit.num_inputs + 1 + g_idx
        wires[w] = (va & vb) if gate.op == "AND" else (va ^ vb)

    outs: list[int] = []
    for olit in circuit.outputs:
        vo = wires[lit_wire(olit)]
        if olit & 1:
            vo = (~vo) & mask
        outs.append(vo & mask)
    return outs


def simulate_single(circuit: XAGCircuit, bits: list[int]) -> list[int]:
    """Evaluate circuit on one boolean input vector of length num_inputs."""
    words = [1 if b else 0 for b in bits]
    return simulate_word64(circuit, words, mask=1)


class XAGBuilder:
    """Ergonomic, strash-capable builder for constructing valid topological XAGCircuits."""

    def __init__(self, num_inputs: int, strash: bool = True) -> None:
        self.num_inputs = num_inputs
        self.strash = strash
        self.gates: list[XAGGate] = []
        self._table: dict[tuple[str, int, int], int] = {}

    def inp(self, idx: int) -> int:
        if idx < 0 or idx >= self.num_inputs:
            raise IndexError(f"input index {idx} out of range [0, {self.num_inputs})")
        return input_lit(idx)

    @staticmethod
    def const(val: int) -> int:
        return 1 if val else 0

    @staticmethod
    def inv(lit: int) -> int:
        return lit ^ 1

    def xor2(self, a: int, b: int) -> int:
        if a == 0:
            return b
        if b == 0:
            return a
        if a == 1:
            return b ^ 1
        if b == 1:
            return a ^ 1
        if a == b:
            return 0
        if (a ^ 1) == b:
            return 1

        # Push inversions out of XOR so strash catches XOR(!a, b) == !XOR(a, b)
        flip = (a & 1) ^ (b & 1)
        pa, pb = a & ~1, b & ~1
        if pa > pb:
            pa, pb = pb, pa
        key = ("XOR", pa, pb)
        if self.strash and key in self._table:
            return self._table[key] ^ flip
        g_idx = len(self.gates)
        self.gates.append(XAGGate(op="XOR", a=pa, b=pb))
        lit = gate_lit(self.num_inputs, g_idx)
        if self.strash:
            self._table[key] = lit
        return lit ^ flip

    def and2(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        if a == 1:
            return b
        if b == 1:
            return a
        if a == b:
            return a
        if (a ^ 1) == b:
            return 0
        if a > b:
            a, b = b, a
        key = ("AND", a, b)
        if self.strash and key in self._table:
            return self._table[key]
        g_idx = len(self.gates)
        self.gates.append(XAGGate(op="AND", a=a, b=b))
        lit = gate_lit(self.num_inputs, g_idx)
        if self.strash:
            self._table[key] = lit
        return lit

    def or2(self, a: int, b: int) -> int:
        return self.inv(self.and2(self.inv(a), self.inv(b)))

    def mux(self, sel: int, t_val: int, f_val: int) -> int:
        # XAG-native MUX: f ^ (sel & (t ^ f)) — uses only ONE AND gate!
        return self.xor2(f_val, self.and2(sel, self.xor2(t_val, f_val)))

    def xor_many(self, lits: list[int]) -> int:
        if not lits:
            return 0
        # Cancel pairs identically (x ^ x = 0, x ^ !x = 1)
        const_flip = 0
        counts: dict[int, int] = {}
        for l in lits:
            if l == 0:
                continue
            if l == 1:
                const_flip ^= 1
                continue
            if l & 1:
                const_flip ^= 1
                l ^= 1
            counts[l] = counts.get(l, 0) ^ 1
        active = [l for l, c in sorted(counts.items()) if c]
        if not active:
            return const_flip
        # Balanced tree
        cur = active
        while len(cur) > 1:
            nxt: list[int] = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.xor2(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0] ^ const_flip

    def and_many(self, lits: list[int]) -> int:
        """Balanced binary AND tree (minimum multiplicative depth ceil(log2(k)))."""
        if not lits:
            return 1
        seen: set[int] = set()
        active: list[int] = []
        for l in lits:
            if l == 0:
                return 0
            if l == 1:
                continue
            if (l ^ 1) in seen:
                return 0
            if l not in seen:
                seen.add(l)
                active.append(l)
        if not active:
            return 1
        cur = sorted(active)
        while len(cur) > 1:
            nxt: list[int] = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.and2(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0]

    def build(self, outputs: list[int], prune: bool = True) -> XAGCircuit:
        circ = XAGCircuit(num_inputs=self.num_inputs, gates=self.gates, outputs=outputs)
        return prune_dead_gates(circ) if prune else circ

"""Diverse XAG multiplicative-depth optimization miners + adversarial miners for anti-gaming proof.

Honest Miners (genuinely distinct algorithms, all produce formally CEC-equivalent XAG circuits):
  1. AlgebraicTreeMiner   : Flattens associative AND chains into minimum-depth balanced binary
                            trees, collapses linear XOR cones, and extracts common AND prefixes.
  2. DistributiveFactorMiner : Applies algebraic GF(2) distributive factoring over XOR sums of
                            AND products: (a & b) ^ (a & c) -> a & (b ^ c), directly slashing
                            AND_count in GF(2^m) multipliers and ANF S-boxes, plus balanced trees.
  3. HybridPortfolioMiner : Full portfolio combining prefix-tree comparator resynthesis / exact
                            low-degree ANF factoring + distributive factoring + 3/4-input cone
                            depth-minimal resynthesis + recursive bilinear Karatsuba with
                            CaDiCaL self-check!

Adversarial Miners (for live verification that the incentive mechanism zeroes every attack):
  - NonEquivCheaterMiner  : Submits a tiny depth-0 fake circuit -> caught by CaDiCaL CEC.
  - SybilRelabelCloner    : Copies another miner's circuit, permutes gate order, flips commutative
                            operands, pushes XOR negations, and adds dead gates -> caught by
                            canonical WL `structural_hash` -> score 0.0.
"""

from __future__ import annotations

import itertools
import random
from collections import Counter

from gatezero.baseline import baseline_optimize
from gatezero.cec import check_equivalence
from gatezero.circuit import (
    XAGBuilder,
    XAGCircuit,
    XAGGate,
    evaluate_metrics,
    lit_is_neg,
    lit_wire,
    prune_dead_gates,
    simulate_word64,
)


def _is_better(a: XAGCircuit, b: XAGCircuit) -> bool:
    ma = evaluate_metrics(a)
    mb = evaluate_metrics(b)
    return (ma.and_depth, ma.and_count, ma.live_gates) < (mb.and_depth, mb.and_count, mb.live_gates)


# ---------------------------------------------------------------------------
# Pass 1: Associative AND-chain balancing & XOR-cone flattening (depth crusher)
# ---------------------------------------------------------------------------
def pass_balance_and_xor(circuit: XAGCircuit) -> XAGCircuit:
    """Flatten associative AND/XOR cones and rebuild AND cones as minimum-depth balanced trees."""
    n_in = circuit.num_inputs
    b = XAGBuilder(num_inputs=n_in, strash=True)

    # Track depth of each built wire so balanced trees pair lowest-depth inputs first (Huffman!)
    built_depth: dict[int, int] = {0: 0}
    for i in range(n_in):
        built_depth[b.inp(i)] = 0

    def w_depth(lit: int) -> int:
        return built_depth.get(lit & ~1, 0)

    def huffman_and(lits: list[int]) -> int:
        """Depth-optimal greedy pairing of AND leaves (minimizes max AND depth)."""
        seen: set[int] = set()
        items: list[tuple[int, int]] = []
        for l in lits:
            if l == 0:
                return 0
            if l == 1:
                continue
            if (l ^ 1) in seen:
                return 0
            if l not in seen:
                seen.add(l)
                items.append((w_depth(l), l))
        if not items:
            return 1
        while len(items) > 1:
            items.sort(key=lambda t: (t[0], t[1]))
            d1, l1 = items.pop(0)
            d2, l2 = items.pop(0)
            merged = b.and2(l1, l2)
            # Record depth if newly created node
            if (merged & ~1) not in built_depth:
                built_depth[merged & ~1] = max(d1, d2) + 1
            items.append((w_depth(merged), merged))
        return items[0][1]

    # Collect positive AND-leaves and XOR-leaves from original DAG
    gates = circuit.gates
    # Map old wire -> new literal, and also record flat AND factors / flat XOR summands
    wire_new: list[int] = [0] + [b.inp(i) for i in range(n_in)]
    and_factors: dict[int, list[int]] = {}
    xor_terms: dict[int, list[int]] = {}

    def map_lit(lit: int) -> int:
        v = wire_new[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if g.op == "AND":
            leaves: list[int] = []
            for child_lit in (g.a, g.b):
                cw = lit_wire(child_lit)
                if not lit_is_neg(child_lit) and cw in and_factors:
                    leaves.extend(and_factors[cw])
                else:
                    leaves.append(map_lit(child_lit))
            out_lit = huffman_and(leaves)
            wire_new.append(out_lit)
            if not lit_is_neg(out_lit):
                and_factors[w] = leaves
        else:
            # Flatten XOR trees to cancel duplicate terms (x ^ x = 0)
            terms: list[int] = []
            for child_lit in (g.a, g.b):
                cw = lit_wire(child_lit)
                if cw in xor_terms:
                    terms.extend(xor_terms[cw])
                    if lit_is_neg(child_lit):
                        terms.append(1)
                else:
                    terms.append(map_lit(child_lit))
            # Reduce mod 2
            const_flip = 0
            cnt: dict[int, int] = {}
            for t in terms:
                if t == 0:
                    continue
                if t == 1:
                    const_flip ^= 1
                    continue
                if t & 1:
                    const_flip ^= 1
                    t ^= 1
                cnt[t] = cnt.get(t, 0) ^ 1
            reduced = [t for t, c in sorted(cnt.items()) if c]
            if const_flip:
                reduced.append(1)
            prev_n = len(b.gates)
            out_lit = b.xor_many(reduced)
            # Record depths for any newly minted intermediate XOR nodes in topological order
            for new_idx in range(prev_n, len(b.gates)):
                ng = b.gates[new_idx]
                nw_lit = 2 * (n_in + 1 + new_idx)
                built_depth[nw_lit] = max(w_depth(ng.a), w_depth(ng.b))
            if (out_lit & ~1) not in built_depth:
                built_depth[out_lit & ~1] = max((w_depth(t) for t in reduced if t > 1), default=0)
            wire_new.append(out_lit)
            xor_terms[w] = reduced

    outs = [map_lit(o) for o in circuit.outputs]
    return b.build(outs, prune=True)


# ---------------------------------------------------------------------------
# Pass 2: Algebraic GF(2) Distributive Factoring: (a&b) ^ (a&c) -> a & (b^c)
# ---------------------------------------------------------------------------
def pass_distributive_factoring(circuit: XAGCircuit) -> XAGCircuit:
    """Collect flattened XOR sums of AND products across outputs and factor shared literals.

    Turns (x & y1) ^ (x & y2) ^ ... ^ (x & yk) (k AND gates) into x & (y1 ^ y2 ^ ... ^ yk)
    (1 AND gate!), slashing AND_count on GF(2^m) multipliers, ANF S-boxes, and mux trees.
    """
    n_in = circuit.num_inputs
    base = baseline_optimize(circuit)
    gates = base.gates

    # Identify gates used ONLY by XOR parents vs shared AND nodes
    # First collect each wire's flattened XOR representation in terms of non-XOR literals
    xor_expr: list[tuple[int, frozenset[int]]] = [(0, frozenset())]  # wire 0 = const 0
    for i in range(n_in):
        xor_expr.append((0, frozenset([2 * (i + 1)])))

    def lit_xor_expr(lit: int) -> tuple[int, frozenset[int]]:
        c, s = xor_expr[lit_wire(lit)]
        return (c ^ (lit & 1)), s

    and_gate_operands: dict[int, tuple[int, int]] = {}  # positive lit -> (a, b)

    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if g.op == "XOR":
            ca, sa = lit_xor_expr(g.a)
            cb, sb = lit_xor_expr(g.b)
            xor_expr.append((ca ^ cb, sa ^ sb))
        else:
            lit = 2 * w
            xor_expr.append((0, frozenset([lit])))
            and_gate_operands[lit] = (g.a, g.b)

    # Rebuild circuit with greedy distributive factoring on every XOR-sum node that feeds an output or AND
    b = XAGBuilder(num_inputs=n_in, strash=True)
    rebuilt_wire: dict[int, int] = {0: 0}
    for i in range(n_in):
        rebuilt_wire[i + 1] = b.inp(i)

    def remap_old_lit(lit: int) -> int:
        v = rebuilt_wire[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    def factor_xor_sum(const_bit: int, term_lits: frozenset[int]) -> int:
        """Iteratively factor common operands from positive AND terms in an XOR sum."""
        # Separate AND-gate terms from non-AND terms
        and_pairs: list[tuple[int, int]] = []
        plain_terms: list[int] = [1] if const_bit else []

        for t in sorted(term_lits):
            if t in and_gate_operands:
                oa, ob = and_gate_operands[t]
                ra, rb = remap_old_lit(oa), remap_old_lit(ob)
                # Simplify trivial cases right away
                if ra == 0 or rb == 0:
                    continue
                if ra == 1:
                    plain_terms.append(rb)
                    continue
                if rb == 1:
                    plain_terms.append(ra)
                    continue
                if ra == rb:
                    plain_terms.append(ra)
                    continue
                if (ra ^ 1) == rb:
                    continue
                and_pairs.append((ra, rb) if ra <= rb else (rb, ra))
            else:
                plain_terms.append(remap_old_lit(t))

        # Cancel duplicate pairs mod 2
        pair_counts = Counter(and_pairs)
        active_pairs = [p for p, cnt in sorted(pair_counts.items()) if cnt & 1]

        # Greedy factoring loop: pick literal appearing in >= 2 pairs, factor it out!
        factored_terms: list[int] = list(plain_terms)
        while active_pairs:
            lit_freq: Counter[int] = Counter()
            for a, c in active_pairs:
                lit_freq[a] += 1
                if c != a:
                    lit_freq[c] += 1
            best_lit, best_cnt = max(lit_freq.items(), key=lambda kv: (kv[1], -kv[0]))
            if best_cnt < 2:
                break
            co_factors: list[int] = []
            remaining: list[tuple[int, int]] = []
            for a, c in active_pairs:
                if a == best_lit:
                    co_factors.append(c)
                elif c == best_lit:
                    co_factors.append(a)
                else:
                    remaining.append((a, c))
            xor_co = b.xor_many(co_factors)
            factored_terms.append(b.and2(best_lit, xor_co))
            active_pairs = remaining

        for a, c in active_pairs:
            factored_terms.append(b.and2(a, c))

        return b.xor_many(factored_terms)

    # Iterative topological forward pass (eliminates RecursionError on deep MAX_GATES=4096 chains)
    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if g.op == "AND":
            ra = remap_old_lit(g.a)
            rb = remap_old_lit(g.b)
            rebuilt_wire[w] = b.and2(ra, rb)
        else:
            c_bit, s_lits = xor_expr[w]
            rebuilt_wire[w] = factor_xor_sum(c_bit, s_lits)

    new_outs = [remap_old_lit(o) for o in base.outputs]
    return b.build(new_outs, prune=True)


# ---------------------------------------------------------------------------
# Pass 3: Exact Multiplicative-Depth Prefix-Tree Rewrite for Ripple Chains
#         AND Exact 3/4-input Local Cone Resynthesis (Boyar-Peralta / ANF)
# ---------------------------------------------------------------------------
def _detect_and_rewrite_prefix_chain(circuit: XAGCircuit) -> XAGCircuit:
    """Detect ripple-recurrence patterns `r_i = g_i ^ (p_i & r_{i-1})` and rewrite them
    as an O(log k) Kogge-Stone / Brent-Kung parallel prefix tree!

    In FHE comparators, adders, priority encoders, and carry chains, this single algebraic
    identity slashes AND_depth from O(k) down to O(ceil(log2 k)) with 100% formal equivalence:
      (g_hi, p_hi) o (g_lo, p_lo) = (g_hi ^ (p_hi & g_lo), p_hi & p_lo)
    provided g_hi and p_hi are disjoint (e.g. g_i = !a_i & b_i, p_i = !(a_i ^ b_i) -> g_i & p_i = 0,
    so OR == XOR!). We verify exact equivalence with CaDiCaL before accepting!
    """
    n_in = circuit.num_inputs
    base = baseline_optimize(circuit)
    gates = base.gates

    # Precompute exact AND depth per wire so we always follow the deeper recurrence branch!
    wire_depth: list[int] = [0] * (n_in + 1)
    for g in gates:
        da = wire_depth[lit_wire(g.a)]
        db = wire_depth[lit_wire(g.b)]
        wire_depth.append(max(da, db) + (1 if g.op == "AND" else 0))

    # Map wire -> gate (allowing negated XOR outputs by tracking polarity)
    def get_gate(lit: int) -> XAGGate | None:
        w = lit_wire(lit)
        if w <= n_in:
            return None
        return gates[w - n_in - 1]

    # Try to unroll any chain: wire = g_i ^ (p_i & prev) (tracking polarity cleanly)
    def unroll_chain(start_lit: int) -> list[tuple[int, int]] | None:
        """Returns [(g_0, p_0), (g_1, p_1), ...] from LSB to MSB if length >= 3."""
        steps: list[tuple[int, int]] = []
        cur = start_lit
        visited: set[int] = set()
        while True:
            if cur in visited:
                break
            visited.add(cur)
            g = get_gate(cur)
            if g is None or g.op != "XOR":
                break
            cur_flip = cur & 1
            ga = get_gate(g.a) if not lit_is_neg(g.a) else None
            gb = get_gate(g.b) if not lit_is_neg(g.b) else None
            found = False
            # Pick the AND child whose deeper operand has strictly higher AND_depth
            candidates: list[tuple[int, int, int, int]] = []
            for and_side, other_side in ((ga, g.b), (gb, g.a)):
                if and_side is not None and and_side.op == "AND":
                    la, lb = and_side.a, and_side.b
                    da, db = wire_depth[lit_wire(la)], wire_depth[lit_wire(lb)]
                    if da > db:
                        prev_lit, p_lit, prev_d = la, lb, da
                    elif db > da:
                        prev_lit, p_lit, prev_d = lb, la, db
                    else:
                        continue
                    candidates.append((prev_d, other_side ^ cur_flip, p_lit, prev_lit))
            if candidates:
                candidates.sort(key=lambda x: x[0], reverse=True)
                _, g_step, p_lit, prev_lit = candidates[0]
                steps.append((g_step, p_lit))
                cur = prev_lit
                found = True
            if not found:
                break
        if len(steps) < 2:
            return None
        # Base case: cur is g_0, p_0 = 1 (unused at base)
        steps.append((cur, 1))
        steps.reverse()  # Now index 0 is base g_0, index k is MSB
        return steps

    # Check if any output or internal wire is a deep ripple chain
    chains: dict[int, list[tuple[int, int]]] = {}
    for g_idx in range(len(gates)):
        w = n_in + 1 + g_idx
        c = unroll_chain(2 * w)
        if c is not None and len(c) >= 4:
            chains[w] = c

    if not chains:
        return base

    # Rebuild with balanced binary prefix composition for detected chains
    b = XAGBuilder(num_inputs=n_in, strash=True)
    wire_map: dict[int, int] = {0: 0}
    for i in range(n_in):
        wire_map[i + 1] = b.inp(i)

    def remap(lit: int) -> int:
        v = wire_map[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    def compose_prefix(items: list[tuple[int, int]]) -> tuple[int, int]:
        """Balanced binary-midpoint composition of affine carry steps (depth <= ceil(log2(4096)) = 12)."""
        if len(items) == 1:
            return items[0]
        mid = len(items) // 2
        g_lo, p_lo = compose_prefix(items[:mid])
        g_hi, p_hi = compose_prefix(items[mid:])
        g_new = b.xor2(g_hi, b.and2(p_hi, g_lo))
        p_new = b.and2(p_hi, p_lo)
        return g_new, p_new

    # Iterative forward topological pass
    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if w in chains:
            mapped_steps = [(remap(g_l), remap(p_l)) for g_l, p_l in chains[w]]
            g_res, _ = compose_prefix(mapped_steps)
            wire_map[w] = g_res
        else:
            ma, mb = remap(g.a), remap(g.b)
            wire_map[w] = b.and2(ma, mb) if g.op == "AND" else b.xor2(ma, mb)

    new_outs = [remap(o) for o in base.outputs]
    cand = b.build(new_outs, prune=True)

    # Always formally verify via CaDiCaL CEC before accepting prefix rewrite!
    if check_equivalence(base, cand).is_equivalent and _is_better(cand, base):
        return cand
    return base


# ---------------------------------------------------------------------------
# Pass 4: Exact Minimum-AND-Depth 4-Variable Sub-Cone Resynthesis
# ---------------------------------------------------------------------------
def _synthesize_anf_factored_4var(b: XAGBuilder, lits: list[int], tt: int) -> int:
    """Synthesize a <=4-variable Boolean function into low-depth, low-AND XAG via exact
    Shannon/Davio decomposition + factored ANF (guaranteed AND_depth <= 2 for any 4-var fn!).

    Theorem: Every 4-variable Boolean function has multiplicative depth <= 2 (and <= 3 AND gates
    in almost all cases):
      f(x0, x1, x2, x3) = f_0(x0,x1,x2) ^ (x3 & d_3(x0,x1,x2))
    where any 3-variable function has multiplicative depth <= 2 (<= 2 ANDs via Davio expansion
    or 1 AND if quadratic/cubic factorable). Even better: splitting as 2+2 variables:
      f(x0,x1,x2,x3) = a(x0,x1) ^ (x2 & b(x0,x1)) ^ (x3 & c(x0,x1)) ^ ((x2 & x3) & d(x0,x1))
    guarantees AND_depth <= 2 ALWAYS because each 2-variable function has AND_depth <= 1!
    """
    n = len(lits)
    assert 1 <= n <= 4

    def synth_2var(v0: int, v1: int, t2: int) -> int:
        # 4-bit truth table: bit (b0 + 2*b1)
        c0 = t2 & 1
        c1 = ((t2 >> 1) & 1) ^ c0
        c2 = ((t2 >> 2) & 1) ^ c0
        c12 = ((t2 >> 3) & 1) ^ c0 ^ c1 ^ c2
        if c12 == 0:
            terms = ([1] if c0 else []) + ([v0] if c1 else []) + ([v1] if c2 else [])
            return b.xor_many(terms)
        # c12 == 1: (v0 ^ c2) & (v1 ^ c1) ^ (c0 ^ (c1 & c2)) -> ALWAYS 1 AND gate, depth 1!
        lhs = v0 ^ c2
        rhs = v1 ^ c1
        const_fix = c0 ^ (c1 & c2)
        return b.and2(lhs, rhs) ^ const_fix

    if n == 1:
        c0 = tt & 1
        c1 = ((tt >> 1) & 1) ^ c0
        if c1 == 0:
            return c0
        return lits[0] ^ c0

    if n == 2:
        return synth_2var(lits[0], lits[1], tt)

    if n == 3:
        # Try all 3 variable splits to pick fewest ANDs (depth <= 2 guaranteed!)
        best_cost = (999, 999)
        best_split = (0, 1, 2)
        for piv in range(3):
            others = [i for i in range(3) if i != piv]
            t_lo = 0
            t_hi = 0
            for idx in range(4):
                m_lo = ((idx & 1) << others[0]) | (((idx >> 1) & 1) << others[1])
                m_hi = m_lo | (1 << piv)
                if (tt >> m_lo) & 1:
                    t_lo |= 1 << idx
                if (tt >> m_hi) & 1:
                    t_hi |= 1 << idx
            t_diff = t_lo ^ t_hi
            # Count ANDs needed
            def _ands2(t: int) -> int:
                return ((t >> 3) ^ (t >> 2) ^ (t >> 1) ^ t) & 1
            if t_diff == 0:
                cost = (_ands2(t_lo), _ands2(t_lo))
            elif t_diff in (0x0, 0xF):
                cost = (_ands2(t_lo), _ands2(t_lo))
            else:
                # 1 AND for piv & diff + ANDs inside lo and diff
                c_lo = _ands2(t_lo)
                c_df = _ands2(t_diff)
                depth = max(c_lo, 1 + c_df)
                cost = (depth, c_lo + c_df + 1)
            if cost < best_cost:
                best_cost = cost
                best_split = (others[0], others[1], piv)

        i0, i1, piv = best_split
        t_lo = 0
        t_hi = 0
        for idx in range(4):
            m_lo = ((idx & 1) << i0) | (((idx >> 1) & 1) << i1)
            m_hi = m_lo | (1 << piv)
            if (tt >> m_lo) & 1:
                t_lo |= 1 << idx
            if (tt >> m_hi) & 1:
                t_hi |= 1 << idx
        t_diff = t_lo ^ t_hi
        f_lo = synth_2var(lits[i0], lits[i1], t_lo)
        if t_diff == 0:
            return f_lo
        f_diff = synth_2var(lits[i0], lits[i1], t_diff)
        return b.xor2(f_lo, b.and2(lits[piv], f_diff))

    # n == 4: 2+2 Davio split across all 3 unordered pairs -> GUARANTEED AND_depth <= 2!
    # Pick split minimizing estimated AND count
    best_pair = (0, 1)
    best_ands = 999
    for p0, p1 in ((0, 1), (0, 2), (0, 3)):
        q0, q1 = [i for i in range(4) if i not in (p0, p1)]
        # Build four 2-var tables for (q0, q1): f00, f10, f01, f11
        tables = [0, 0, 0, 0]
        for q_idx in range(4):
            base_m = ((q_idx & 1) << q0) | (((q_idx >> 1) & 1) << q1)
            for p_idx in range(4):
                m = base_m | ((p_idx & 1) << p0) | (((p_idx >> 1) & 1) << p1)
                if (tt >> m) & 1:
                    tables[p_idx] |= 1 << q_idx
        a_t = tables[0]
        b_t = tables[0] ^ tables[1]
        c_t = tables[0] ^ tables[2]
        d_t = tables[0] ^ tables[1] ^ tables[2] ^ tables[3]

        def _is_lin(t: int) -> bool:
            return (((t >> 3) ^ (t >> 2) ^ (t >> 1) ^ t) & 1) == 0

        est = (0 if _is_lin(a_t) else 1)
        for t in (b_t, c_t, d_t):
            if t != 0:
                est += (0 if _is_lin(t) else 1) + (0 if t == 0xF else 1)
        if d_t != 0:
            est += 1  # p0 & p1
        if est < best_ands:
            best_ands = est
            best_pair = (p0, p1)

    p0, p1 = best_pair
    q0, q1 = [i for i in range(4) if i not in (p0, p1)]
    tables = [0, 0, 0, 0]
    for q_idx in range(4):
        base_m = ((q_idx & 1) << q0) | (((q_idx >> 1) & 1) << q1)
        for p_idx in range(4):
            m = base_m | ((p_idx & 1) << p0) | (((p_idx >> 1) & 1) << p1)
            if (tt >> m) & 1:
                tables[p_idx] |= 1 << q_idx
    a_t = tables[0]
    b_t = tables[0] ^ tables[1]
    c_t = tables[0] ^ tables[2]
    d_t = tables[0] ^ tables[1] ^ tables[2] ^ tables[3]

    terms: list[int] = [synth_2var(lits[q0], lits[q1], a_t)]
    if b_t:
        fb = synth_2var(lits[q0], lits[q1], b_t)
        terms.append(b.and2(lits[p0], fb))
    if c_t:
        fc = synth_2var(lits[q0], lits[q1], c_t)
        terms.append(b.and2(lits[p1], fc))
    if d_t:
        fd = synth_2var(lits[q0], lits[q1], d_t)
        p01 = b.and2(lits[p0], lits[p1])
        terms.append(b.and2(p01, fd))
    return b.xor_many(terms)


def pass_cone_resynthesis(circuit: XAGCircuit) -> XAGCircuit:
    """Find 3- or 4-input sub-cones with high local AND_depth and resynthesize them to depth <= 2!"""
    base = baseline_optimize(circuit)
    n_in = base.num_inputs
    gates = base.gates

    # Compute support (input set) for every wire (stop tracking if support > 4)
    support: list[frozenset[int] | None] = [frozenset()] + [frozenset([i]) for i in range(n_in)]
    local_depth: list[int] = [0] * (n_in + 1)

    for g in gates:
        sa = support[lit_wire(g.a)]
        sb = support[lit_wire(g.b)]
        da = local_depth[lit_wire(g.a)]
        db = local_depth[lit_wire(g.b)]
        local_depth.append(max(da, db) + (1 if g.op == "AND" else 0))
        if sa is not None and sb is not None:
            u = sa | sb
            support.append(u if len(u) <= 4 else None)
        else:
            support.append(None)

    # Identify candidate wires with support <= 4 AND local_depth >= 2 (can be compressed!)
    resynth_targets: dict[int, tuple[list[int], int]] = {}
    for g_idx in range(len(gates)):
        w = n_in + 1 + g_idx
        sup = support[w]
        if sup is not None and 2 <= len(sup) <= 4 and local_depth[w] >= 2:
            sup_list = sorted(sup)
            k = len(sup_list)
            # Compute exact truth table of wire w over its k support inputs in 1 bit-parallel sim
            words = [0] * n_in
            for pos, inp_idx in enumerate(sup_list):
                w_bits = 0
                for v in range(1 << k):
                    if (v >> pos) & 1:
                        w_bits |= 1 << v
                words[inp_idx] = w_bits
            # Evaluate sub-DAG directly up to g_idx without re-validating XAGCircuit
            mask = (1 << (1 << k)) - 1
            sim_wires = [0] * (n_in + 1 + g_idx + 1)
            for inp_idx in sup_list:
                sim_wires[inp_idx + 1] = words[inp_idx]
            for s_idx in range(g_idx + 1):
                sg = gates[s_idx]
                va = sim_wires[lit_wire(sg.a)]
                if sg.a & 1:
                    va = (~va) & mask
                vb = sim_wires[lit_wire(sg.b)]
                if sg.b & 1:
                    vb = (~vb) & mask
                sim_wires[n_in + 1 + s_idx] = (va & vb) if sg.op == "AND" else (va ^ vb)
            tt = sim_wires[w]
            resynth_targets[w] = (sup_list, tt)

    if not resynth_targets:
        return base

    # Rebuild circuit iteratively replacing target cones with exact depth<=2 resynthesis
    b = XAGBuilder(num_inputs=n_in, strash=True)
    wire_map: dict[int, int] = {0: 0}
    for i in range(n_in):
        wire_map[i + 1] = b.inp(i)

    def remap(lit: int) -> int:
        v = wire_map[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if w in resynth_targets:
            sup_list, tt = resynth_targets[w]
            in_lits = [b.inp(i) for i in sup_list]
            wire_map[w] = _synthesize_anf_factored_4var(b, in_lits, tt)
        else:
            ma, mb = remap(g.a), remap(g.b)
            wire_map[w] = b.and2(ma, mb) if g.op == "AND" else b.xor2(ma, mb)

    new_outs = [remap(o) for o in base.outputs]
    cand = b.build(new_outs, prune=True)
    return cand if _is_better(cand, base) else base


# ---------------------------------------------------------------------------
# Pass 5: Affine-Cut Cone Resynthesis (peels through affine input masks!)
# ---------------------------------------------------------------------------
def pass_affine_cut_resynthesis(circuit: XAGCircuit) -> XAGCircuit:
    """Find internal 3- or 4-cut cones rooted at ANY linear (XOR-only) boundary wires!

    Crucial for `affine_masked_core`: even when primary inputs are scrambled by a dense
    8x8 invertible F_2 matrix A, the outputs of the linear input layer still have AND_depth == 0!
    Treating depth-0 linear wires as cut leaves lets us recover exact depth<=2 cones INSIDE
    affine-masked circuits!
    """
    base = baseline_optimize(circuit)
    n_in = base.num_inputs
    gates = base.gates

    # Compute AND depth of every wire
    depth: list[int] = [0] * (n_in + 1)
    for g in gates:
        da = depth[lit_wire(g.a)]
        db = depth[lit_wire(g.b)]
        depth.append(max(da, db) + (1 if g.op == "AND" else 0))

    # Depth-0 wires that directly feed an AND gate define the true nonlinear-layer affine boundary.
    # Pure XOR combinations of those boundary wires propagate their union support instead of
    # spawning phantom extra leaves that would push a 4-input masked S-box cone past size 4!
    and_boundary_d0: set[int] = set()
    for g in gates:
        if g.op == "AND":
            for op_lit in (g.a, g.b):
                ow = lit_wire(op_lit)
                if ow > 0 and depth[ow] == 0:
                    and_boundary_d0.add(ow)

    leaf_support: list[frozenset[int] | None] = [frozenset()] + [frozenset([i + 1]) for i in range(n_in)]
    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if depth[w] == 0:
            if w in and_boundary_d0:
                leaf_support.append(frozenset([w]))
            else:
                sa = leaf_support[lit_wire(g.a)]
                sb = leaf_support[lit_wire(g.b)]
                if sa is not None and sb is not None and len(sa | sb) <= 4:
                    leaf_support.append(sa | sb)
                else:
                    leaf_support.append(frozenset([w]))
        else:
            sa = leaf_support[lit_wire(g.a)]
            sb = leaf_support[lit_wire(g.b)]
            if sa is not None and sb is not None:
                u = sa | sb
                leaf_support.append(u if len(u) <= 4 else None)
            else:
                leaf_support.append(None)

    # Find depth>=2 wires whose depth-0 cut has <= 4 linear leaves
    cut_targets: dict[int, tuple[list[int], int]] = {}
    for g_idx in range(len(gates)):
        w = n_in + 1 + g_idx
        sup = leaf_support[w]
        if sup is not None and 2 <= len(sup) <= 4 and depth[w] >= 2:
            cut_wires = sorted(sup)
            k = len(cut_wires)
            # Simulate ONLY the sub-DAG above cut_wires by evaluating truth table over cut_wires!
            cut_pos = {cw: pos for pos, cw in enumerate(cut_wires)}
            mask = (1 << (1 << k)) - 1
            vals: dict[int, int] = {0: 0}
            for cw, pos in cut_pos.items():
                bits = 0
                for v in range(1 << k):
                    if (v >> pos) & 1:
                        bits |= 1 << v
                vals[cw] = bits

            # Iterative post-order evaluation over the sub-DAG above cut_wires
            stack: list[tuple[int, bool]] = [(w, False)]
            while stack:
                tw, expanded = stack.pop()
                if tw in vals:
                    continue
                gg = gates[tw - n_in - 1]
                wa, wb = lit_wire(gg.a), lit_wire(gg.b)
                if not expanded:
                    stack.append((tw, True))
                    if wb not in vals:
                        stack.append((wb, False))
                    if wa not in vals:
                        stack.append((wa, False))
                else:
                    va = vals[wa]
                    if lit_is_neg(gg.a):
                        va = (~va) & mask
                    vb = vals[wb]
                    if lit_is_neg(gg.b):
                        vb = (~vb) & mask
                    vals[tw] = (va & vb) if gg.op == "AND" else (va ^ vb)

            tt = vals[w]
            cut_targets[w] = (cut_wires, tt)

    if not cut_targets:
        return base

    b = XAGBuilder(num_inputs=n_in, strash=True)
    wire_map: dict[int, int] = {0: 0}
    for i in range(n_in):
        wire_map[i + 1] = b.inp(i)

    def remap(lit: int) -> int:
        v = wire_map[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if w in cut_targets:
            cut_wires, tt = cut_targets[w]
            leaf_lits = [remap(2 * cw) for cw in cut_wires]
            wire_map[w] = _synthesize_anf_factored_4var(b, leaf_lits, tt)
        else:
            ma, mb = remap(g.a), remap(g.b)
            wire_map[w] = b.and2(ma, mb) if g.op == "AND" else b.xor2(ma, mb)

    new_outs = [remap(o) for o in base.outputs]
    cand = b.build(new_outs, prune=True)
    return cand if _is_better(cand, base) else base


# ---------------------------------------------------------------------------
# Pass 6: General Bilinear Karatsuba Synthesis over Depth-0 Linear Wires
#         (works on raw GF(2^m) multipliers AND inside GL(n, F_2) affine masks!)
# ---------------------------------------------------------------------------
def pass_karatsuba_bilinear(circuit: XAGCircuit, *, recursive_level2: bool = False) -> XAGCircuit:
    """Detect bilinear product grids u_i & v_j over depth-0 linear wires and apply algebraic
    Karatsuba identities over GF(2) at zero extra AND depth:

      Level 1 (pairwise off-diagonal Karatsuba):
        (u_i & v_j) ^ (u_j & v_i)  ==  ((u_i ^ u_j) & (v_i ^ v_j)) ^ (u_i & v_i) ^ (u_j & v_j)
        Cuts m^2 ANDs -> m(m+1)/2 ANDs (m=4: 16->10, m=5: 25->15, m=6: 36->21).

      Level 2 (recursive 4-term Karatsuba merge when recursive_level2=True):
        Whenever two off-diagonal pairs P(a,d) and P(b,c) ALWAYS co-occur in the same XOR sums
        and the 4 supporting Level-1 terms K(a,b), K(c,d), K(a,c), K(b,d) are materialized:
        P(a,d) ^ P(b,c) == (u_a^u_b^u_c^u_d)&(v_a^v_b^v_c^v_d)
                           ^ K(a,b) ^ K(c,d) ^ K(a,c) ^ K(b,d) ^ D_a ^ D_b ^ D_c ^ D_d
        Cuts m=4: 16->9 (-43.8%), m=5: 25->14 (-44.0%), m=6: 36->18 (-50.0%) at AND_depth=1!

    Operates purely on depth-0 linear boundary wires so it penetrates GL(n, F_2) affine masks,
    and verifies formal equivalence via CaDiCaL before accepting.
    """
    base = baseline_optimize(circuit)
    n_in = base.num_inputs
    gates = base.gates

    # 1. Compute exact AND depth of every wire
    depth: list[int] = [0] * (n_in + 1)
    for g in gates:
        da = depth[lit_wire(g.a)]
        db = depth[lit_wire(g.b)]
        depth.append(max(da, db) + (1 if g.op == "AND" else 0))

    # 2. Express every depth <= 1 wire as (const_bit, frozenset_of_d1_AND_wires, frozenset_of_d0_wires)
    #    where d1_AND_wires are positive wire indices of depth-1 AND gates.
    d1_and_ops: dict[int, tuple[int, int]] = {}  # wire w -> (lit_a, lit_b) with depth == 0
    xor_d1_expr: dict[int, tuple[int, frozenset[int], frozenset[int]]] = {
        0: (0, frozenset(), frozenset())
    }
    for i in range(n_in):
        xor_d1_expr[i + 1] = (0, frozenset(), frozenset([2 * (i + 1)]))

    def get_d1_expr(lit: int) -> tuple[int, frozenset[int], frozenset[int]]:
        w = lit_wire(lit)
        c, a_set, l_set = xor_d1_expr[w]
        return (c ^ (lit & 1)), a_set, l_set

    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if depth[w] == 0:
            # Keep depth-0 linear wire atomic as a leaf literal so affine input masks stay intact!
            xor_d1_expr[w] = (0, frozenset(), frozenset([2 * w]))
        elif depth[w] == 1:
            if g.op == "AND":
                d1_and_ops[w] = (g.a, g.b)
                xor_d1_expr[w] = (0, frozenset([w]), frozenset())
            else:
                ca, aa, la = get_d1_expr(g.a)
                cb, ab, lb = get_d1_expr(g.b)
                xor_d1_expr[w] = (ca ^ cb, aa ^ ab, la ^ lb)

    if len(d1_and_ops) < 4:
        return base

    # 3. Collect all boundary "sink" XOR wires where depth-1 XOR sums leave the depth-1 layer:
    #    either as primary outputs of depth 1, or as operands of depth >= 2 gates!
    #    (Never include bare depth-1 AND gates as sinks — they are built directly as AND leaves.)
    sink_wires: set[int] = set()
    for o in base.outputs:
        ow = lit_wire(o)
        if depth[ow] == 1 and ow not in d1_and_ops:
            sink_wires.add(ow)
    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if depth[w] >= 2:
            for op_lit in (g.a, g.b):
                ow = lit_wire(op_lit)
                if depth[ow] == 1 and ow not in d1_and_ops:
                    sink_wires.add(ow)

    if not sink_wires:
        return base

    # Signature of each depth-1 AND gate: exact frozenset of sink wires whose XOR sum contains it
    and_sinks: dict[int, set[int]] = {w: set() for w in d1_and_ops}
    for sw in sink_wires:
        _, a_set, _ = xor_d1_expr[sw]
        for aw in a_set:
            if aw in and_sinks:
                and_sinks[aw].add(sw)
    and_sig: dict[int, frozenset[int]] = {w: frozenset(s) for w, s in and_sinks.items() if s}

    # Index depth-1 AND gates by unordered pair of depth-0 operands
    pair_to_and: dict[tuple[int, int], int] = {}
    for w, (la, lb) in d1_and_ops.items():
        if w in and_sig:
            key = (la, lb) if la <= lb else (lb, la)
            pair_to_and[key] = w

    def lookup_and(la: int, lb: int) -> int | None:
        return pair_to_and.get((la, lb) if la <= lb else (lb, la))

    # 4. Discover symmetric bilinear grids U x V with exact diagonal bijection pi: U <-> V
    #    where for every i != j, off-diagonals (u_i, v_j) and (u_j, v_i) have IDENTICAL sink signatures!
    #    This cleanly separates true diagonals (kept anchors) from off-diagonals (replaced by Karatsuba)
    #    even when multiple off-diagonal pairs land in the same sink bucket (e.g. degree m-1) or
    #    when inputs/outputs are scrambled by random GL(n, F_2) affine masks!
    adj: dict[int, set[int]] = {}
    for la, lb in pair_to_and:
        adj.setdefault(la, set()).add(lb)
        adj.setdefault(lb, set()).add(la)

    # Extract connected bipartite components (U, V) of the depth-1 AND operand graph
    visited_nodes: set[int] = set()
    l1_pairs: list[tuple[int, int, int, int, int, int, int, int, frozenset[int]]] = []
    diag_pair_to_l1: dict[tuple[int, int], int] = {}
    diag_uv: dict[int, tuple[int, int]] = {}

    for start in sorted(adj):
        if start in visited_nodes:
            continue
        color: dict[int, int] = {start: 0}
        queue = [start]
        is_bip = True
        while queue:
            u = queue.pop(0)
            for nb in sorted(adj[u]):
                if nb not in color:
                    color[nb] = 1 - color[u]
                    queue.append(nb)
                elif color[nb] == color[u]:
                    is_bip = False
        visited_nodes.update(color.keys())
        if not is_bip:
            continue
        u_nodes = sorted(x for x, c in color.items() if c == 0)
        v_nodes = sorted(x for x, c in color.items() if c == 1)
        m = len(u_nodes)
        if m < 2 or len(v_nodes) != m or m > 12:
            continue
        # Require complete m x m bipartite product grid
        if not all(lookup_and(u, v) is not None for u in u_nodes for v in v_nodes):
            continue

        # Backtracking search for symmetric diagonal bijection pi: u_nodes[k] -> v_nodes[perm[k]]
        # Constraint: for all a < b, and_sig[(u_a, v_b)] == and_sig[(u_b, v_a)]
        chosen_v: list[int] = []
        used_v: set[int] = set()
        solution_v: list[int] | None = None
        bt_steps = 0
        max_bt_steps = 10_000

        def _backtrack(idx: int) -> bool:
            nonlocal solution_v, bt_steps
            bt_steps += 1
            if bt_steps > max_bt_steps:
                return False
            if idx == m:
                solution_v = list(chosen_v)
                return True
            u_cur = u_nodes[idx]
            for v_cand in v_nodes:
                if v_cand in used_v:
                    continue
                ok = True
                for prev_i in range(idx):
                    u_prev = u_nodes[prev_i]
                    v_prev = chosen_v[prev_i]
                    w_ab = lookup_and(u_prev, v_cand)
                    w_ba = lookup_and(u_cur, v_prev)
                    if w_ab is None or w_ba is None or and_sig[w_ab] != and_sig[w_ba]:
                        ok = False
                        break
                if ok:
                    chosen_v.append(v_cand)
                    used_v.add(v_cand)
                    if _backtrack(idx + 1):
                        return True
                    used_v.remove(v_cand)
                    chosen_v.pop()
            return False

        if not _backtrack(0) or solution_v is None:
            continue

        # Register diagonals and all C(m, 2) symmetric off-diagonal Level-1 Karatsuba pairs!
        diags = [lookup_and(u_nodes[k], solution_v[k]) for k in range(m)]
        assert all(d is not None for d in diags)
        diag_list: list[int] = [int(d) for d in diags]  # type: ignore[arg-type]
        for k in range(m):
            diag_uv[diag_list[k]] = (u_nodes[k], solution_v[k])

        for i in range(m):
            for j in range(i + 1, m):
                u1, v1, d1 = u_nodes[i], solution_v[i], diag_list[i]
                u2, v2, d2 = u_nodes[j], solution_v[j], diag_list[j]
                w1 = lookup_and(u1, v2)
                w2 = lookup_and(u2, v1)
                assert w1 is not None and w2 is not None
                sig = and_sig[w1]
                if d1 > d2:
                    u1, u2, v1, v2, d1, d2 = u2, u1, v2, v1, d2, d1
                pair_idx = len(l1_pairs)
                l1_pairs.append((w1, w2, u1, u2, v1, v2, d1, d2, sig))
                diag_pair_to_l1[(d1, d2)] = pair_idx

    if not l1_pairs:
        return base

    # 5. Optional Level-2 Recursive Karatsuba merge:
    #    Find two Level-1 pairs idx1=(d_a, d_d) and idx2=(d_b, d_c) in the SAME sink signature
    #    (so P(a,d) ^ P(b,c) ALWAYS co-occur!) whose 4 distinct diagonals {d_a, d_b, d_c, d_d}
    #    have ALL 4 supporting L1 pairs (a,b), (c,d), (a,c), (b,d) still materialized!
    l2_merges: list[tuple[int, int, tuple[int, int, int, int], tuple[int, int, int, int]]] = []
    # Track which L1 pairs are eliminated (replaced by an L2 quad-AND) vs pinned as support
    eliminated_l1: set[int] = set()
    pinned_support_l1: set[int] = set()

    if recursive_level2 and len(l1_pairs) >= 6:
        l1_by_sig: dict[frozenset[int], list[int]] = {}
        for idx, rec in enumerate(l1_pairs):
            l1_by_sig.setdefault(rec[8], []).append(idx)

        for sig, idxs in sorted(l1_by_sig.items(), key=lambda kv: (-len(kv[1]), sorted(kv[0]))):
            if len(idxs) < 2:
                continue
            for p_i in range(len(idxs)):
                i1 = idxs[p_i]
                if i1 in eliminated_l1 or i1 in pinned_support_l1:
                    continue
                da, dd = l1_pairs[i1][6], l1_pairs[i1][7]
                for p_j in range(p_i + 1, len(idxs)):
                    i2 = idxs[p_j]
                    if i2 in eliminated_l1 or i2 in pinned_support_l1:
                        continue
                    db, dc = l1_pairs[i2][6], l1_pairs[i2][7]
                    if len({da, db, dc, dd}) != 4:
                        continue
                    # Check consistent U/V orientation across all 4 diagonals
                    ua, va = diag_uv[da]
                    ub, vb = diag_uv[db]
                    uc, vc = diag_uv[dc]
                    ud, vd = diag_uv[dd]
                    # Verify that the 4 off-diagonal pairs (a,b), (c,d), (a,c), (b,d) exist in l1_pairs
                    # AND are NOT eliminated!
                    def _l1_key(x: int, y: int) -> int | None:
                        return diag_pair_to_l1.get((x, y) if x < y else (y, x))

                    s_ab = _l1_key(da, db)
                    s_cd = _l1_key(dc, dd)
                    s_ac = _l1_key(da, dc)
                    s_bd = _l1_key(db, dd)
                    supports = (s_ab, s_cd, s_ac, s_bd)
                    if all(s is not None and s not in eliminated_l1 for s in supports):
                        # Verify alignment of (u, v) on each involved L1 pair (avoid swapped polarity)
                        valid_orient = True
                        for (x, y), (ux, vx, uy, vy) in (
                            ((da, dd), (ua, va, ud, vd)),
                            ((db, dc), (ub, vb, uc, vc)),
                            ((da, db), (ua, va, ub, vb)),
                            ((dc, dd), (uc, vc, ud, vd)),
                            ((da, dc), (ua, va, uc, vc)),
                            ((db, dd), (ub, vb, ud, vd)),
                        ):
                            w_xy = lookup_and(ux, vy)
                            w_yx = lookup_and(uy, vx)
                            l1_rec = l1_pairs[_l1_key(x, y)]  # type: ignore[index]
                            if {w_xy, w_yx} != {l1_rec[0], l1_rec[1]}:
                                valid_orient = False
                                break
                        if valid_orient:
                            sup_tuple = (s_ab, s_cd, s_ac, s_bd)  # type: ignore[assignment]
                            l2_merges.append((i1, i2, (da, db, dc, dd), sup_tuple))
                            eliminated_l1.add(i1)
                            eliminated_l1.add(i2)
                            pinned_support_l1.update(sup_tuple)  # type: ignore[arg-type]
                            break

    # 6. Rebuild circuit applying all Level-1 and Level-2 Karatsuba substitutions at sink wires!
    b = XAGBuilder(num_inputs=n_in, strash=True)
    wire_map: dict[int, int] = {0: 0}
    for i in range(n_in):
        wire_map[i + 1] = b.inp(i)

    def remap(lit: int) -> int:
        v = wire_map[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    # Pre-build depth-0 linear wires first so Karatsuba ANDs can reference them directly
    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if depth[w] == 0:
            wire_map[w] = b.xor2(remap(g.a), remap(g.b))

    # Materialize kept Level-1 Karatsuba AND gates: K(i) = (u1 ^ u2) & (v1 ^ v2)
    l1_k_lit: dict[int, int] = {}
    for idx, (_, _, u1, u2, v1, v2, _d1, _d2, _) in enumerate(l1_pairs):
        if idx not in eliminated_l1:
            l1_k_lit[idx] = b.and2(b.xor2(remap(u1), remap(u2)), b.xor2(remap(v1), remap(v2)))

    # Materialize Level-2 quad Karatsuba AND gates: Q = (ua^ub^uc^ud) & (va^vb^vc^vd)
    l2_q_lit: list[int] = []
    for _i1, _i2, (da, db, dc, dd), _sup in l2_merges:
        ua, va = diag_uv[da]
        ub, vb = diag_uv[db]
        uc, vc = diag_uv[dc]
        ud, vd = diag_uv[dd]
        su = b.xor_many([remap(ua), remap(ub), remap(uc), remap(ud)])
        sv = b.xor_many([remap(va), remap(vb), remap(vc), remap(vd)])
        l2_q_lit.append(b.and2(su, sv))

    def build_sink(sw: int) -> int:
        c_bit, a_set, l_set = xor_d1_expr[sw]
        rem_ands = set(a_set)
        terms: list[int] = [1] if c_bit else []
        for l_lit in sorted(l_set):
            terms.append(remap(l_lit))

        # Apply Level-2 merges first
        for m_idx, (i1, i2, (da, db, dc, dd), (s_ab, s_cd, s_ac, s_bd)) in enumerate(l2_merges):
            w1a, w1b = l1_pairs[i1][0], l1_pairs[i1][1]
            w2a, w2b = l1_pairs[i2][0], l1_pairs[i2][1]
            if w1a in rem_ands and w1b in rem_ands and w2a in rem_ands and w2b in rem_ands:
                rem_ands.difference_update((w1a, w1b, w2a, w2b))
                terms.append(l2_q_lit[m_idx])
                terms.extend([l1_k_lit[s_ab], l1_k_lit[s_cd], l1_k_lit[s_ac], l1_k_lit[s_bd]])
                terms.extend([remap(2 * da), remap(2 * db), remap(2 * dc), remap(2 * dd)])

        # Apply remaining Level-1 Karatsuba pairs
        for idx, (w1, w2, _u1, _u2, _v1, _v2, d1, d2, _) in enumerate(l1_pairs):
            if idx in eliminated_l1:
                continue
            if w1 in rem_ands and w2 in rem_ands:
                rem_ands.remove(w1)
                rem_ands.remove(w2)
                terms.append(l1_k_lit[idx])
                terms.append(remap(2 * d1))
                terms.append(remap(2 * d2))

        # Keep any unmerged depth-1 ANDs (e.g. diagonal terms themselves)
        for aw in sorted(rem_ands):
            terms.append(remap(2 * aw))

        return b.xor_many(terms)

    # Iterative forward pass: all depth-0 wires are built above, depth-1 ANDs before sinks,
    # and topological gate order guarantees every operand wire is already in wire_map.
    for g_idx, g in enumerate(gates):
        w = n_in + 1 + g_idx
        if w in wire_map:
            continue
        if w in sink_wires:
            wire_map[w] = build_sink(w)
        else:
            ma, mb = remap(g.a), remap(g.b)
            wire_map[w] = b.and2(ma, mb) if g.op == "AND" else b.xor2(ma, mb)

    new_outs = [remap(o) for o in base.outputs]
    cand = b.build(new_outs, prune=True)
    if check_equivalence(base, cand).is_equivalent and _is_better(cand, base):
        return cand
    return base


# ---------------------------------------------------------------------------
# Concrete Miner Strategies
# ---------------------------------------------------------------------------
class BaseMinerSolver:
    name: str = "base"

    def solve(self, circuit: XAGCircuit) -> XAGCircuit:
        raise NotImplementedError


class AlgebraicTreeMiner(BaseMinerSolver):
    """Miner 1: Fast associative AND-tree depth balancing + XOR cancellation + prefix collapse."""

    name = "algebraic_tree_miner"

    def solve(self, circuit: XAGCircuit) -> XAGCircuit:
        c = baseline_optimize(circuit)
        c1 = pass_balance_and_xor(c)
        c2 = _detect_and_rewrite_prefix_chain(c1)
        best = c1 if _is_better(c1, c) else c
        if _is_better(c2, best):
            best = c2
        return best


class DistributiveFactorMiner(BaseMinerSolver):
    """Miner 2: GF(2) distributive product factoring + Level-1 Karatsuba pair-sharing + balanced trees."""

    name = "distributive_factor_miner"

    def solve(self, circuit: XAGCircuit) -> XAGCircuit:
        base = baseline_optimize(circuit)
        best = base
        for pipeline in (
            [pass_distributive_factoring, pass_balance_and_xor],
            [pass_balance_and_xor, pass_distributive_factoring, pass_balance_and_xor],
            [lambda c: pass_karatsuba_bilinear(c, recursive_level2=False), pass_balance_and_xor],
            [pass_balance_and_xor, lambda c: pass_karatsuba_bilinear(c, recursive_level2=False)],
        ):
            cur = base
            for fn in pipeline:
                nxt = fn(cur)
                if _is_better(nxt, cur):
                    cur = nxt
            if _is_better(cur, best):
                best = cur
        return best


class HybridPortfolioMiner(BaseMinerSolver):
    """Miner 3: Full portfolio (prefix-tree + affine-cut 4-var resynthesis + recursive Karatsuba + factoring)."""

    name = "hybrid_resynth_miner"

    def solve(self, circuit: XAGCircuit) -> XAGCircuit:
        base = baseline_optimize(circuit)
        candidates: list[XAGCircuit] = [base]

        # Pipeline A: Affine-cut cone resynthesis -> distributive factoring -> balance
        c_a = pass_affine_cut_resynthesis(base)
        c_a = pass_distributive_factoring(c_a)
        c_a = pass_balance_and_xor(c_a)
        candidates.append(c_a)

        # Pipeline B: Prefix-tree carry collapse -> affine-cut resynthesis -> distributive factoring
        c_b = _detect_and_rewrite_prefix_chain(base)
        c_b = pass_affine_cut_resynthesis(c_b)
        c_b = pass_distributive_factoring(c_b)
        c_b = pass_balance_and_xor(c_b)
        candidates.append(c_b)

        # Pipeline C: Distributive factoring first -> affine-cut resynthesis -> prefix-tree
        c_c = pass_distributive_factoring(base)
        c_c = pass_balance_and_xor(c_c)
        c_c = _detect_and_rewrite_prefix_chain(c_c)
        c_c = pass_affine_cut_resynthesis(c_c)
        candidates.append(c_c)

        # Pipeline D: Primary-input 4-var cone resynthesis -> balance
        c_d = pass_cone_resynthesis(base)
        c_d = pass_distributive_factoring(c_d)
        c_d = pass_balance_and_xor(c_d)
        candidates.append(c_d)

        # Pipeline E: Recursive Level-2 Karatsuba bilinear synthesis -> depth balance
        c_e = pass_karatsuba_bilinear(base, recursive_level2=True)
        c_e = pass_balance_and_xor(c_e)
        candidates.append(c_e)

        # Pipeline F: Depth balance first -> Level-2 Karatsuba (catches mixed GF2 + ripple cores)
        c_f = pass_balance_and_xor(base)
        c_f = pass_karatsuba_bilinear(c_f, recursive_level2=True)
        candidates.append(c_f)

        # Pick best candidate that passes self-CEC!
        candidates.sort(key=lambda x: (evaluate_metrics(x).and_depth, evaluate_metrics(x).and_count, evaluate_metrics(x).live_gates))
        for cand in candidates:
            if check_equivalence(base, cand).is_equivalent:
                return cand
        return base


# ---------------------------------------------------------------------------
# Adversarial Miners (to demonstrate live anti-gaming defenses!)
# ---------------------------------------------------------------------------
class NonEquivCheaterMiner(BaseMinerSolver):
    """Submits a bogus 0-AND-depth linear circuit (fails CaDiCaL CEC with counterexample)."""

    name = "adversarial_cheater"

    def solve(self, circuit: XAGCircuit) -> XAGCircuit:
        b = XAGBuilder(num_inputs=circuit.num_inputs, strash=True)
        outs = [b.xor2(b.inp(i % circuit.num_inputs), b.inp((i + 1) % circuit.num_inputs)) for i in range(len(circuit.outputs))]
        return b.build(outs, prune=True)


def obfuscate_as_sybil_clone(circuit: XAGCircuit, seed: int = 42) -> XAGCircuit:
    """Create a Sybil clone by swapping operands, appending dead gates, and pushing XOR negations.

    Semantically and structurally identical — designed to test that canonical WL `structural_hash`
    catches obfuscated clones and assigns score 0.0!
    """
    rng = random.Random(seed)
    n_in = circuit.num_inputs
    new_gates: list[XAGGate] = []
    # Map old wire -> (new_wire, flip_bit)
    wire_map: dict[int, tuple[int, int]] = {w: (w, 0) for w in range(n_in + 1)}

    def remap(lit: int) -> int:
        nw, fl = wire_map[lit_wire(lit)]
        return (2 * nw) ^ (lit & 1) ^ fl

    for g_idx, g in enumerate(circuit.gates):
        # Occasionally insert a dead decoy gate
        if rng.random() < 0.25 and len(new_gates) < 4000:
            decoy_a = 2 * rng.randint(1, n_in)
            decoy_b = 2 * rng.randint(1, n_in)
            new_gates.append(XAGGate(op="XOR", a=decoy_a, b=decoy_b))

        ma, mb = remap(g.a), remap(g.b)
        # Swap commutative operands randomly
        if rng.random() < 0.5:
            ma, mb = mb, ma

        out_flip = 0
        if g.op == "XOR" and rng.random() < 0.5:
            # Push a negation into one operand and record flip on output
            ma ^= 1
            out_flip = 1

        new_w = n_in + 1 + len(new_gates)
        new_gates.append(XAGGate(op=g.op, a=ma, b=mb))
        wire_map[n_in + 1 + g_idx] = (new_w, out_flip)

    new_outs = [remap(o) for o in circuit.outputs]
    return XAGCircuit(num_inputs=n_in, gates=new_gates, outputs=new_outs)

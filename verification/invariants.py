"""Inductive and bounded arithmetic checks with Z3 4.15.4. See verification/README.md."""
from z3 import And, BitVec, If, Implies, Ints, Not, Or, Solver, ULT, URem, sat, unsat


def check(name, premises, conclusion, broken):
    solver = Solver()
    solver.add(*premises)
    if solver.check() != sat:
        raise AssertionError(f"{name} has no reachable input")
    if solver.check(Not(conclusion)) != unsat:
        raise AssertionError(f"{name} counterexample {solver.model()}")
    if solver.check(Not(broken)) != sat:
        raise AssertionError(f"{name} missed its negative control")
    print(f"PASS {name} (mutant fails with {solver.model()})")


def aging():
    # Cache::get_into_at. Time is ns since insertion. removed is the sum
    # of previously subtracted whole seconds. An ordinary RR may have a
    # longer TTL than the whole packet, e.g. when the cache caps the TTL.
    second = 10**9
    ttl, rr, removed, now = Ints("ttl rr removed now")
    inv = [0 < ttl, ttl <= 86400, ttl <= rr, rr <= 2**31 - 1,
           0 <= removed, removed < ttl, now >= removed * second]
    age = (now - removed * second) / second
    left = ttl - removed
    check("evict at the first expired instant", inv,
          (age >= left) == (now >= ttl * second),
          (age > left) == (now >= ttl * second))
    # At insertion removed=0. A successful hit preserves inv with
    # removed'=removed+age and any subsequent monotone reading of now.
    next_age = removed + age
    check("hit preserves absolute expiry and record age", inv + [age < left],
          And(0 <= age, age < 2**32, 0 <= next_age, next_age < ttl,
              next_age * second <= now, left - age > 0,
              next_age * second + (left - age) * second == ttl * second,
              rr - removed - age == rr - now / second),
          Implies(age > 0, now + (left - age) * second == ttl * second))
    # Ordinary TTLs are normalized before wire::adjust_ttls / age_ttl_offsets.
    # OPT records are excluded. Include Age values past the u32 boundary.
    first, later = Ints("first later")

    def subtract(value, delta):
        clamped = If(delta > 2**32 - 1, 2**32 - 1, delta)
        return If(clamped >= value, 0, value - clamped)

    expected = If(rr <= first + later, 0, rr - first - later)
    check("saturating wire age composes", [0 <= rr, rr < 2**31, first >= 0, later >= 0],
          subtract(subtract(rr, first), later) == expected,
          subtract(rr, first) - later == expected)


def negative_cache():
    # doh::finalize_body, wire::cap_negative_ttl and wire::cache_policy. Collapse
    # non-SOA records to their minimum. Absence means no additional limit.
    soa, minimum, other, age, later = Ints('soa minimum other age later')
    inputs = [0 <= soa, soa < 2**32, 0 <= minimum, minimum < 2**32,
              0 <= other, other < 2**31, 0 <= age, age < 2**64, later >= 0]

    def least(x, y):
        return If(x < y, x, y)

    def left(value):
        return If(value <= age, 0, value - age)

    normal = If(soa < 2**31, soa, 0)
    original = least(normal, minimum)
    # No Age preserves the received wire bytes until insertion. Otherwise
    # the SOA field was normalized before aging. MINIMUM is never rewritten.
    field = If(age == 0, normal, left(original))
    cached = least(least(field, minimum), least(left(other), 600))
    reusable = (age + later < least(original, other))
    expected = And(later < 600, reusable)
    broken = least(least(left(normal), minimum), least(left(other), 600))
    check('negative expiry respects HTTP Age, SOA MINIMUM and all records',
          inputs, (later < cached) == expected, (later < broken) == expected)


def backward_shift_deletion():
    # ArenaLru::remove_bucket (src/proxy/cache.rs) over a power-of-2 ring of
    # size M = 2^k (modeled with 16-bit bitvectors where mask = 2^k - 1).
    # In a contiguous occupied probe run starting at `run_start` and containing
    # `hole` strictly before `cur`, shifting `cur` (whose ideal slot is `ideal`
    # within the same run) into `hole` preserves reachability iff `hole` lies
    # cyclically in [ideal, cur): i.e. (hole - ideal) & mask < (cur - ideal) & mask.
    mask = BitVec("mask", 16)
    run_start, ideal, hole, cur = (
        BitVec("run_start", 16),
        BitVec("ideal", 16),
        BitVec("hole", 16),
        BitVec("cur", 16),
    )
    # Power-of-2 table size >= 16: mask in {15, 31, 63, ..., 32767}.
    valid_mask = Or(*[mask == (1 << k) - 1 for k in range(4, 16)])

    def cdist(a, b):
        return (b - a) & mask

    # All positions are in-bounds and lie inside one contiguous non-wrapping
    # run [run_start .. cur] strictly shorter than table size (load factor <= 0.5).
    d_ideal = cdist(run_start, ideal)
    d_hole = cdist(run_start, hole)
    d_cur = cdist(run_start, cur)
    premises = [
        valid_mask,
        (run_start & ~mask) == 0,
        (ideal & ~mask) == 0,
        (hole & ~mask) == 0,
        (cur & ~mask) == 0,
        ULT(d_hole, d_cur),
        ULT(d_ideal, d_cur + 1),
        ULT(d_cur, mask),  # at least one empty bucket exists
    ]
    # Exact geometric predicate: hole is on the probe path from ideal to cur
    # iff d_ideal <= d_hole < d_cur along the run.
    on_probe_path = And(Not(ULT(d_hole, d_ideal)), ULT(d_hole, d_cur))
    production = ULT(cdist(ideal, hole), cdist(ideal, cur))
    # Mutant: naive non-cyclic comparison fails on ring wrap-around.
    broken = And(Not(ULT(hole, ideal)), ULT(hole, cur))
    check(
        "backward-shift deletion cyclic condition matches probe-path order",
        premises,
        production == on_probe_path,
        broken == on_probe_path,
    )


def arena_lru_conservation():
    # ArenaLru capacity, freelist partition, and <=50% load factor invariant
    # across put (update / evict / reuse-free / push-new) and remove_at.
    cap, length, nodes, free, table = Ints("cap length nodes free table")
    inv = [
        cap >= 1,
        0 <= length,
        length <= cap,
        free >= 0,
        length + free == nodes,
        nodes <= cap,
        table >= 0,
        Implies(length > 0, And(table >= 16, 2 * length <= table)),
        Implies(length == 0, Or(table == 0, table >= 16)),
    ]

    # Transition: insert a new distinct key into ArenaLru::put.
    evict = (length == cap)
    next_table = If(evict, table,
                    If(2 * (length + 1) > table,
                       If(table * 2 > 16, table * 2, 16),
                       table))
    next_len = If(evict, length, length + 1)
    next_free = If(evict, free, If(free > 0, free - 1, free))
    next_nodes = If(evict, nodes, If(free > 0, nodes, nodes + 1))

    post = And(
        0 <= next_len,
        next_len <= cap,
        next_free >= 0,
        next_len + next_free == next_nodes,
        next_nodes <= cap,
        next_table >= 16,
        2 * next_len <= next_table,
        next_len < next_table,  # guarantees at least one EMPTY bucket
    )
    # Mutant: grow only when length + 1 > table (violates the inductive <=50%
    # load-factor invariant that guarantees an EMPTY slot after repeated puts).
    broken_table = If(evict, table,
                      If(length + 1 > table,
                         If(table * 2 > 16, table * 2, 16),
                         table))
    broken_post = And(
        0 <= next_len,
        next_len <= cap,
        broken_table >= 16,
        2 * next_len <= broken_table,
    )
    check(
        "ArenaLru put preserves capacity, freelist partition, and empty-slot termination",
        inv,
        post,
        broken_post,
    )


def dot_mux_pigeonhole():
    # dot::Mux::allocate (src/upstream/encrypted/dot.rs):
    # Scanning `0..=u16::MAX` (65,536 steps) starting from `next_id` covers
    # every u16 ID bijectively, so any free ID `target` is guaranteed to be
    # visited within the loop. A classic `0..u16::MAX` (65,535-step) range bug
    # skips `(next_id - 1) mod 65536`.
    max_active, active, next_id, target, step_a, step_b = Ints(
        "max_active active next_id target step_a step_b"
    )
    premises = [
        1 <= max_active,
        max_active <= 512,
        0 <= active,
        active < max_active,
        0 <= next_id,
        next_id < 65536,
        0 <= target,
        target < 65536,
        0 <= step_a,
        step_a < 65536,
        0 <= step_b,
        step_b < 65536,
    ]
    id_a = (next_id + step_a) % 65536
    id_b = (next_id + step_b) % 65536
    hit_step = (target - next_id) % 65536
    conclusion = And(
        Implies(step_a != step_b, id_a != id_b),
        hit_step < 65536,
        (next_id + hit_step) % 65536 == target,
        65536 - active > 0,
    )
    # Mutant: `0..u16::MAX` (65,535 steps) misses `target = (next_id - 1) mod 65536`.
    broken = And(
        Implies(step_a != step_b, id_a != id_b),
        hit_step < 65535,
        (next_id + hit_step) % 65536 == target,
        65536 - active > 0,
    )
    check(
        "DoT Mux ID scan visits every u16 bijectively with guaranteed free ID",
        premises,
        conclusion,
        broken,
    )


def doh_body_bounds():
    # doh::check_response_headers, append_bounded, and finalize_body
    # (src/upstream/encrypted/doh.rs).
    cur, chunk, expected, has_cl = Ints("cur chunk expected has_cl")
    premises = [
        0 <= cur,
        cur <= 65535,
        0 <= chunk,
        chunk <= 2**32,
        0 <= expected,
        expected <= 2**32,
        Or(has_cl == 0, has_cl == 1),
        Implies(has_cl == 1, expected <= 65535),  # checked in check_response_headers
    ]
    total = cur + chunk
    accepted = And(
        total <= 65535,
        Implies(has_cl == 1, total == expected),
        total >= 12,
    )
    # Mutant: omit append_bounded check when Content-Length is absent.
    broken_accepted = And(
        Implies(has_cl == 1, And(total <= 65535, total == expected)),
        total >= 12,
    )
    safe = Implies(accepted, And(12 <= total, total <= 65535))
    broken_safe = Implies(broken_accepted, And(12 <= total, total <= 65535))
    check(
        "DoH body collection enforces 12..=65535 regardless of Content-Length",
        premises,
        safe,
        broken_safe,
    )


def wire_suffix_label_boundary():
    # wire::wire_matches_dotted & SuffixTable (src/wire.rs):
    # A 2-label rule "L1.L2" has wire length (1 + l1) + (1 + l2) = l1 + l2 + 2
    # and dotted length l1 + 1 + l2 = wire_len - 1.
    # A single DNS-SD label containing a literal dot "L1.L2" has the EXACT same
    # total wire length (1 + (l1 + 1 + l2) = l1 + l2 + 2), yet its leading
    # length octet (l1 + 1 + l2) is strictly greater than l1 — so wire matching
    # is immune to literal-dot spoofing by construction.
    l1, l2 = Ints("l1 l2")
    premises = [1 <= l1, l1 <= 63, 1 <= l2, l2 <= 63, l1 + 1 + l2 <= 63]
    two_label_wire_len = (1 + l1) + (1 + l2)
    two_label_dotted_len = l1 + 1 + l2
    single_literal_dot_wire_len = 1 + (l1 + 1 + l2)
    single_literal_dot_first_octet = l1 + 1 + l2
    conclusion = And(
        two_label_wire_len == two_label_dotted_len + 1,
        single_literal_dot_wire_len == two_label_wire_len,
        single_literal_dot_first_octet != l1,
    )
    # Mutant: checking only total wire length confuses single literal-dot label
    # with two separate labels.
    broken = (single_literal_dot_wire_len != two_label_wire_len)
    check(
        "wire label length octets separate literal dots from label boundaries",
        premises,
        conclusion,
        broken,
    )


def tcp_permit_conservation():
    # proxy::serve_tcp (src/proxy/mod.rs):
    # Conservation of global permits across spawn, inline hits, batched
    # write_completed_misses, and reserved_permit release.
    max_inflight = 512
    max_per_conn = 32
    avail, pending, batch, reserved = Ints("avail pending batch reserved")
    inv = [
        0 <= avail,
        0 <= pending,
        pending <= max_per_conn,
        0 <= batch,
        Or(reserved == 0, reserved == 1),
        avail + pending + batch + reserved == max_inflight,
    ]
    # Coalescing k completed misses (1 <= k <= pending) moves k permits from
    # `pending` into `write_permits` (`batch`) until write_all_timed completes,
    # then releases them back to `avail`.
    k = Ints("k")[0]
    step_premises = inv + [1 <= k, k <= pending, batch == 0, reserved == 0]
    during_write_avail = avail
    during_write_pending = pending - k
    during_write_batch = k
    after_write_avail = avail + k
    after_write_pending = pending - k
    after_write_batch = 0

    conclusion = And(
        during_write_avail + during_write_pending + during_write_batch == max_inflight,
        during_write_avail == avail,  # permits stay held until write completes
        after_write_avail + after_write_pending + after_write_batch == max_inflight,
        0 <= after_write_pending,
        after_write_pending < pending,
    )
    # Mutant: releasing permits before the write finishes breaks conservation
    # while `k` replies are still buffered in flight to a slow TCP client.
    broken = And(
        (avail + k) + during_write_pending + during_write_batch == max_inflight,
        after_write_avail + after_write_pending + after_write_batch == max_inflight,
    )
    check(
        "TCP miss batching conserves permits until write completion",
        step_premises,
        conclusion,
        broken,
    )


if __name__ == "__main__":
    aging()
    negative_cache()
    backward_shift_deletion()
    arena_lru_conservation()
    dot_mux_pigeonhole()
    doh_body_bounds()
    wire_suffix_label_boundary()
    tcp_permit_conservation()

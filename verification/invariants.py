"""Inductive arithmetic checks with Z3 4.15.4. See verification/README.md."""
from z3 import And, If, Implies, Ints, Not, Solver, sat, unsat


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
    # Ordinary TTLs are normalized before wire::adjust_ttls. OPT records
    # are excluded. Include Age values past the u32 boundary.
    first, later = Ints("first later")

    def subtract(value, delta):
        clamped = If(delta > 2**32 - 1, 2**32 - 1, delta)
        return If(clamped >= value, 0, value - clamped)

    expected = If(rr <= first + later, 0, rr - first - later)
    check("saturating wire age composes", [0 <= rr, rr < 2**31, first >= 0, later >= 0],
          subtract(subtract(rr, first), later) == expected,
          subtract(rr, first) - later == expected)


def negative_cache():
    # doh::response, wire::cap_negative_ttl and wire::cache_policy. Collapse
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


if __name__ == "__main__":
    aging()
    negative_cache()

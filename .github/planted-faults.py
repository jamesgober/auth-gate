"""Plants one fault at a time in the hash cap's rules and checks that the
rules model fails on each. Run from the crate's folder: python3
.github/planted-faults.py"""

import pathlib
import subprocess
import sys

CAP = pathlib.Path("src/cap.rs")

TURNED_AWAY = "turned away while somebody behind it holds a seat"
FROM_FRESH = "a known browser took a place in the other lane from somebody fresh"
KNOWN_REFUSED = "a known browser refused while one ranked behind it waits"
EARLY = "refused early where somebody new gets a place or a seat"

# (what, the code as it is, the code with the fault, the model's message
# that must come with it). A plant of several changes gives lists.
PLANTS = [
    (
        "no turn for the others",
        "let strangers_turn = s.known_in_a_row >= KNOWN_IN_A_ROW",
        "let strangers_turn = false && s.known_in_a_row >= KNOWN_IN_A_ROW",
        "a stranger passed over",
    ),
    (
        "three known places in a row",
        "const KNOWN_IN_A_ROW: u32 = 2;",
        "const KNOWN_IN_A_ROW: u32 = 3;",
        "three places in a row before a stranger",
    ),
    (
        "the count never starts again",
        "            s.known_in_a_row = 0;\n",
        "",
        "a known browser passed over",
    ),
    (
        "a full other lane pushes nobody out",
        "Some((at, out)) if sign_up || at.is_some_and(",
        "Some((at, out)) if false && (sign_up || true) && at.is_some_and(",
        TURNED_AWAY,
    ),
    (
        "a full other lane spares known browsers waiting there",
        "            .filter(|w| w.stranger())\n            .map(|w| (Self::waiter_rank(w), w.id))",
        "            .filter(|w| w.stranger() && w.claim.account.is_none())\n            .map(|w| (Self::waiter_rank(w), w.id))",
        TURNED_AWAY,
    ),
    (
        "the order leaves out when the network asked",
        "(w.claim.client(), !w.known, used, Self::waiter_rank(w), w.id)",
        "(w.claim.client(), !w.known, used, None::<Instant>, w.id)",
        "a stranger went behind one who came later",
    ),
    (
        "asks remembered by /64 instead of /48",
        "self.wide.or(self.near).filter(|_| self.client())",
        "self.near.filter(|_| self.client())",
        TURNED_AWAY,
    ),
    (
        "a known browser past the known lane keeps its address's rank",
        "            mine = Some(mine.unwrap_or_else(|| now.checked_sub(RECENT).unwrap_or(now)));\n",
        "",
        FROM_FRESH,
    ),
    (
        "a known browser past the known lane pushes nobody out",
        "} else if others >= line && !Self::push_last(s, false, mine) {",
        "} else if others >= line && (claim.account.is_some() || !Self::push_last(s, false, mine)) {",
        KNOWN_REFUSED,
    ),
    (
        "refused early while somebody in line could be pushed out",
        "                .any(|w| w.stranger() && Self::waiter_rank(w).is_some())\n",
        "                .any(|w| w.stranger() && Self::waiter_rank(w).is_some() && false)\n",
        EARLY,
    ),
    (
        "refused early while the other lane has a seat",
        "        others >= usize::from(self.cap.line)\n",
        "        others + 1 >= usize::from(self.cap.line)\n",
        EARLY,
    ),
    (
        "ranks that age in line, as the order was before",
        [
            "    const fn waiter_rank(w: &Waiter) -> Option<Instant> {\n        w.before\n    }",
            "(w.claim.client(), !w.known, used, Self::waiter_rank(w), w.id)",
            "let fresh = |w: &Waiter| Self::waiter_rank(w).is_none();",
            "    fn push_last(s: &mut State, sign_up: bool, mine: Option<Instant>) -> bool {",
            ".map(|w| (Self::waiter_rank(w), w.id))",
            "!Self::push_last(s, true, None))",
            "!Self::push_last(s, false, mine)",
            "            mine = Some(mine.unwrap_or_else(|| now.checked_sub(RECENT).unwrap_or(now)));\n",
            "let mut mine = Self::rank(s, claim, now);",
            ".filter(|w| Cap::waiter_rank(w).is_none())",
            ".any(|w| w.stranger() && Self::waiter_rank(w).is_some())",
        ],
        [
            "    fn waiter_rank(s: &State, w: &Waiter, now: Instant) -> Option<Instant> {\n"
            "        match Self::rank(s, w.claim, now) {\n"
            "            Some(t) if t > w.came => Some(t),\n"
            "            _ => w.before.filter(|t| now.duration_since(*t) < RECENT),\n"
            "        }\n"
            "    }",
            "(w.claim.client(), !w.known, used, Self::waiter_rank(s, w, now), w.id)",
            "let fresh = |w: &Waiter| Self::waiter_rank(s, w, now).is_none();",
            "    fn push_last(&self, s: &mut State, sign_up: bool, mine: Option<Instant>, now: Instant) -> bool {",
            ".map(|w| (Self::waiter_rank(s, w, now), w.id))",
            "!self.push_last(s, true, None, now))",
            "!self.push_last(s, false, mine, now)",
            "",
            "let mine = Self::rank(s, claim, now);",
            ".filter(|w| Cap::waiter_rank(&s, w, ms(t)).is_none())",
            ".any(|w| w.stranger() && Self::waiter_rank(s, w, now).is_some())",
        ],
        FROM_FRESH,
    ),
]

TEST = ["cargo", "test", "--release", "--lib", "every_order_of_tries_keeps_the_rules"]


def main() -> int:
    original = CAP.read_bytes().decode("utf-8")
    missed = []
    try:
        for what, good, bad, meant in PLANTS:
            goods = good if isinstance(good, list) else [good]
            bads = bad if isinstance(bad, list) else [bad]
            planted = original
            for g, b in zip(goods, bads):
                if planted.count(g) != 1:
                    print(f"cannot plant '{what}': {g[:60]!r} is not there once")
                    return 2
                planted = planted.replace(g, b)
            CAP.write_bytes(planted.encode("utf-8"))
            built = subprocess.run(TEST + ["--no-run"], check=False)
            if built.returncode != 0:
                print(f"'{what}' does not build")
                return 2
            ran = subprocess.run(TEST, check=False, capture_output=True, text=True)
            out = ran.stdout + ran.stderr
            # Caught only with the model's own message for this fault.
            caught = ran.returncode != 0 and meant in out
            print(f"{'caught' if caught else 'MISSED'}: {what} (wants: {meant})")
            for line in out.splitlines():
                if meant in line or "panicked" in line or "never reached" in line:
                    print(f"    {line[:300]}")
            if not caught:
                missed.append(what)
    finally:
        CAP.write_bytes(original.encode("utf-8"))
    if missed:
        print(f"the model missed {len(missed)}: {missed}")
        return 1
    print(f"the model caught all {len(PLANTS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

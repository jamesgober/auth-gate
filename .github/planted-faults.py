"""Plants one fault at a time in the hash cap's rules and checks that the
rules model fails on each. Run from the crate's folder: python3
.github/planted-faults.py"""

import pathlib
import subprocess
import sys

CAP = pathlib.Path("src/cap.rs")

TURNED_AWAY = "turned away while somebody behind it holds a seat"

# (what, the code as it is, the code with the fault, the model's message
# that must come with it)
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
        "            .filter(|w| w.stranger())\n            .map(|w| (Self::waiter_rank(s, w, now), w.id))",
        "            .filter(|w| w.stranger() && w.claim.account.is_none())\n            .map(|w| (Self::waiter_rank(s, w, now), w.id))",
        TURNED_AWAY,
    ),
    (
        "the order leaves out when the network asked",
        "            Self::waiter_rank(s, w, now),\n            w.id,",
        "            None::<Instant>,\n            w.id,",
        "a stranger went behind one who came later",
    ),
    (
        "asks remembered by /64 instead of /48",
        "self.wide.or(self.near).filter(|_| self.client())",
        "self.near.filter(|_| self.client())",
        TURNED_AWAY,
    ),
]

TEST = ["cargo", "test", "--release", "--lib", "every_order_of_tries_keeps_the_rules"]


def main() -> int:
    original = CAP.read_text(encoding="utf-8")
    missed = []
    try:
        for what, good, bad, meant in PLANTS:
            if original.count(good) != 1:
                print(f"cannot plant '{what}': the code is not there once")
                return 2
            CAP.write_text(original.replace(good, bad), encoding="utf-8")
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
        CAP.write_text(original, encoding="utf-8")
    if missed:
        print(f"the model missed {len(missed)}: {missed}")
        return 1
    print(f"the model caught all {len(PLANTS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

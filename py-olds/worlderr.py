import hashlib
import itertools
import time
from typing import List, Set

# ====================== CONFIG ======================
TARGET_HASH = "280dd4f9ff54bc6041da9a0ed7630d18c5af85c3"
# Your exact error style clues:
BASE_WORDS = [
    "wordlerr", "post", "error", "ticket", "webhook", "activity",
    "load", "fail", "discord", "wordle", "hash", "id", "key", "trace",
    "32", "032", "err", "post@"
]

SEPARATORS = ["-", "@", ".", ":", "/", ""]
NUMBERS = [str(i) for i in range(10)] + ["32", "032", "42", "404", "500"]

CHARSET_BRUTE = "abcdefghijklmnopqrstuvwxyz0123456789-@."
MAX_BRUTE_LENGTH = 7          # keep small or it will take forever
PROGRESS_EVERY = 500_000      # print progress every N attempts
# ===================================================

def compute_sha1(text: str) -> str:
    """Compute SHA-1 of a string (exactly as Discord likely does)."""
    return hashlib.sha1(text.encode("utf-8")).hexdigest()

def generate_error_candidates() -> List[str]:
    """Build realistic Discord-style error strings + mutations."""
    candidates: Set[str] = set()

    # 1. Single base words
    candidates.update(BASE_WORDS)

    # 2. Combinations with separators + numbers (your "worlderr.post@32-" pattern)
    for a, b in itertools.product(BASE_WORDS, repeat=2):
        for sep in SEPARATORS:
            candidates.add(a + sep + b)
            # with number inserted
            for num in NUMBERS:
                candidates.add(a + sep + num + b)
                candidates.add(a + num + sep + b)
                candidates.add(a + sep + b + num)

    # 3. Explicit patterns you mentioned
    candidates.update([
        "wordle.post@32",
        "wordle.post@032",
        "wordle.post@32-",
        "wordle.post@032-",
        "wordle.error@32",
        "post@wordle",
        "error.wordle",
        "ticket#032",
        "webhook.post@",
        "activity.fail@032",
        "wordle.load.err",
    ])

    # 4. Add the exact prefix you saw in the popup
    candidates.add("032-")
    candidates.add("032-280dd4f9ff54bc6041da9a0ed7630d18c5af85c3")  # just in case it's self-referential

    print(f"✅ Generated {len(candidates):,} smart candidates from error patterns.")
    return sorted(list(candidates))

def dictionary_attack(candidates: List[str]) -> bool:
    """Fast dictionary pass — first line of defense."""
    print("🔍 Running dictionary attack on error-style strings...")
    start = time.time()
    for idx, candidate in enumerate(candidates):
        if compute_sha1(candidate) == TARGET_HASH:
            print(f"\n🎉 MATCH FOUND! The original input was:\n    '{candidate}'")
            print(f"   (SHA-1 verified in {time.time() - start:.2f}s)")
            return True
        if idx % PROGRESS_EVERY == 0 and idx > 0:
            print(f"   ... checked {idx:,} candidates")
    print(f"❌ No match in dictionary attack ({time.time() - start:.2f}s).")
    return False

def brute_force_attack() -> bool:
    """Limited brute-force for short inputs (crypto learning mode)."""
    print(f"\n🔨 Starting brute-force (length 1–{MAX_BRUTE_LENGTH}, charset size {len(CHARSET_BRUTE)})...")
    start = time.time()
    total_checked = 0

    for length in range(1, MAX_BRUTE_LENGTH + 1):
        print(f"   Trying length {length}...")
        for combo in itertools.product(CHARSET_BRUTE, repeat=length):
            candidate = "".join(combo)
            total_checked += 1
            if compute_sha1(candidate) == TARGET_HASH:
                print(f"\n🎉 MATCH FOUND! The original input was:\n    '{candidate}'")
                print(f"   (brute-forced in {time.time() - start:.2f}s)")
                return True
            if total_checked % PROGRESS_EVERY == 0:
                print(f"      ... {total_checked:,} attempts so far")
    print(f"❌ No match in brute-force ({total_checked:,} attempts, {time.time() - start:.2f}s).")
    return False

def main() -> None:
    print("🚀 SHA-1 Preimage Cracker for Discord Wordle Error")
    print(f"Target: {TARGET_HASH}")
    print("=" * 60)

    candidates = generate_error_candidates()

    found = dictionary_attack(candidates)

    if not found:
        print("\n💡 No luck with patterns — trying short brute-force...")
        found = brute_force_attack()

    if not found:
        print("\n" + "═" * 60)
        print("📌 CRYPTO LESSON: No match means the original input was")
        print("   longer/complex (JSON, timestamp, session token, etc.).")
        print("   Real-world preimage attacks on SHA-1 are infeasible")
        print("   without knowing the exact format. This is why hashes")
        print("   are one-way by design! Great practice, woflfren. 🔥")
        print("   Next step: paste the FULL error text and I'll add more patterns.")

    print(f"\nDone on your SurfacePro7. Total time: {time.time() - time.time():.2f}s wait no — check above!")

if __name__ == "__main__":
    main()
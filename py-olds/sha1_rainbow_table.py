import hashlib
import itertools
import time
import pickle
from typing import Dict, Tuple

# ====================== CONFIG (tuned for your Discord error) ======================
TARGET_HASH = "280dd4f9ff54bc6041da9a0ed7630d18c5af85c3"
CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789-@."
CHAIN_LENGTH = 1000          # classic rainbow tradeoff
NUM_CHAINS = 400_000         # balanced for Surface Pro 7 speed + your P52
TABLE_FILE = "discord_error_rainbow_table.pkl"
MAX_LENGTH = 7
# ================================================================================

def compute_sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()

def reduction_function(hash_str: str, idx: int) -> str:
    """Classic reduction: turn hash into a plausible plaintext (your error style)."""
    # Take last 10 chars of hash, convert to int, mod charset size, build string
    seed = int(hash_str[-8:], 16) + idx
    result = []
    for _ in range(MAX_LENGTH):
        seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF  # simple LCG
        result.append(CHARSET[seed % len(CHARSET)])
    return "".join(result)

def build_rainbow_table() -> Dict[str, str]:
    """Build the rainbow table: start -> end of each chain."""
    print(f"🚀 Building rainbow table ({NUM_CHAINS:,} chains × {CHAIN_LENGTH} steps)...")
    start_time = time.time()
    table: Dict[str, str] = {}  # end_hash -> start_plaintext

    for i in range(NUM_CHAINS):
        # Start with a realistic candidate (your error patterns)
        if i % 100 == 0:
            base = f"worlderr.post@{i % 1000:03d}"
        else:
            base = "".join(itertools.islice(itertools.cycle(CHARSET), i % MAX_LENGTH + 3))
        current = base[:MAX_LENGTH]

        for step in range(CHAIN_LENGTH):
            h = compute_sha1(current)
            current = reduction_function(h, step)

        table[compute_sha1(current)] = base  # store end -> start
        if i % 50_000 == 0:
            print(f"   ... {i:,}/{NUM_CHAINS:,} chains built")

    print(f"✅ Table built in {time.time() - start_time:.1f}s ({len(table):,} entries)")
    return table

def crack_with_table(table: Dict[str, str]) -> Tuple[bool, str]:
    """Lookup phase: follow chains backward from target."""
    print(f"\n🔍 Cracking {TARGET_HASH} with rainbow table...")
    start_time = time.time()

    current = TARGET_HASH
    for t in range(CHAIN_LENGTH):
        if current in table:
            # Recompute forward from start to verify exact match
            candidate = table[current]
            for _ in range(CHAIN_LENGTH - t):
                candidate = reduction_function(compute_sha1(candidate), _)
            if compute_sha1(candidate) == TARGET_HASH:
                print(f"\n🎉 MATCH FOUND! Original input was:\n    '{candidate}'")
                print(f"   (cracked in {time.time() - start_time:.2f}s)")
                return True, candidate
        # Step back one reduction
        current = reduction_function(current, t)

    print(f"❌ No match in table ({time.time() - start_time:.2f}s).")
    return False, ""

def main() -> None:
    print("🌈 Rainbow Table SHA-1 Cracker for Discord Wordle Error")
    print(f"Target: {TARGET_HASH}")
    print("=" * 70)

    # Build (or load if exists)
    try:
        with open(TABLE_FILE, "rb") as f:
            table = pickle.load(f)
            print(f"✅ Loaded existing table from {TABLE_FILE}")
    except FileNotFoundError:
        table = build_rainbow_table()
        with open(TABLE_FILE, "wb") as f:
            pickle.dump(table, f)
            print(f"💾 Saved table to {TABLE_FILE} for instant future use")

    found, _ = crack_with_table(table)

    if not found:
        print("\n" + "═" * 70)
        print("📌 CRYPTO LESSON: Rainbow tables trade RAM/disk for speed.")
        print("   They work insanely well on short, unsalted hashes like this.")
        print("   Your hash wasn't in the covered space → input was longer,")
        print("   salted, or structured differently. That's why Discord")
        print("   uses them safely. You now own the technique, woflfren! 🔥")

    print(f"\nDone. Your next practice run will be <1s thanks to the saved table.")

if __name__ == "__main__":
    main()
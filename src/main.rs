use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use digest::Digest;
use indicatif::{ProgressBar, ProgressStyle};
use rand::Rng;
use rayon::prelude::*;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use sysinfo::System;

// ─── Configuration ──────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Config {
    charset: Vec<u8>,
    min_len: usize,
    max_len: usize,
    hash_algo: HashAlgo,
    chain_len: u32,
    num_chains: u64,
    output_dir: PathBuf,
    max_storage_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgo {
    fn name(&self) -> &'static str {
        match self {
            HashAlgo::Md5 => "MD5",
            HashAlgo::Sha1 => "SHA-1",
            HashAlgo::Sha256 => "SHA-256",
        }
    }

    fn hash_len(&self) -> usize {
        match self {
            HashAlgo::Md5 => 16,
            HashAlgo::Sha1 => 20,
            HashAlgo::Sha256 => 32,
        }
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlgo::Md5 => md5::Md5::digest(data).to_vec(),
            HashAlgo::Sha1 => sha1::Sha1::digest(data).to_vec(),
            HashAlgo::Sha256 => sha2::Sha256::digest(data).to_vec(),
        }
    }

    fn hashes_per_sec_estimate() -> &'static str {
        // rough single-core estimates for context
        "MD5 ~50M/s, SHA-1 ~30M/s, SHA-256 ~15M/s per core"
    }
}

// ─── Plaintext Space Maths ──────────────────────────────────────────────────

/// Total number of plaintexts in the space: sum of charset_len^i for i in min..=max
fn space_size(charset_len: u64, min_len: usize, max_len: usize) -> u128 {
    let c = charset_len as u128;
    let mut total: u128 = 0;
    for i in min_len..=max_len {
        total = total.saturating_add(c.saturating_pow(i as u32));
    }
    total
}

/// Convert a numeric index (0..space_size) to a plaintext string
fn index_to_plaintext(mut idx: u128, charset: &[u8], min_len: usize, max_len: usize) -> Vec<u8> {
    let c = charset.len() as u128;
    // figure out which length bucket this index falls into
    let mut len = min_len;
    let mut bucket = c.pow(min_len as u32);
    while idx >= bucket && len < max_len {
        idx -= bucket;
        len += 1;
        bucket = c.pow(len as u32);
    }
    // idx is now the position within the bucket for `len`
    let mut result = vec![0u8; len];
    for i in (0..len).rev() {
        result[i] = charset[(idx % c) as usize];
        idx /= c;
    }
    result
}

/// Reduction function: hash_bytes + chain_position -> index in plaintext space
fn reduce(hash: &[u8], position: u32, space: u128) -> u128 {
    // use first 16 bytes of hash as u128, XOR with position for column diversity
    let mut val: u128 = 0;
    for (i, &b) in hash.iter().take(16).enumerate() {
        val |= (b as u128) << (i * 8);
    }
    val ^= position as u128;
    val %= space;
    val
}

// ─── Chain Generation ───────────────────────────────────────────────────────

/// A single rainbow chain: (start_index, end_index)
#[derive(Clone, Copy)]
struct Chain {
    start: u128,
    end: u128,
}

/// Generate one chain from a starting index
fn generate_chain(start: u128, config: &Config, space: u128) -> Chain {
    let mut current = start;
    for pos in 0..config.chain_len {
        let plaintext =
            index_to_plaintext(current, &config.charset, config.min_len, config.max_len);
        let hash = config.hash_algo.hash(&plaintext);
        current = reduce(&hash, pos, space);
    }
    Chain {
        start,
        end: current,
    }
}

// ─── Table I/O ──────────────────────────────────────────────────────────────

const MAGIC: &[u8; 4] = b"RBOW";
const VERSION: u8 = 1;

fn write_table(path: &Path, chains: &mut [Chain], config: &Config) -> io::Result<()> {
    // sort by endpoint for binary search during lookup
    chains.sort_unstable_by_key(|c| c.end);

    let mut w = BufWriter::new(File::create(path)?);

    // header
    w.write_all(MAGIC)?;
    w.write_u8(VERSION)?;
    w.write_u8(match config.hash_algo {
        HashAlgo::Md5 => 0,
        HashAlgo::Sha1 => 1,
        HashAlgo::Sha256 => 2,
    })?;
    w.write_u32::<LittleEndian>(config.chain_len)?;
    w.write_u8(config.min_len as u8)?;
    w.write_u8(config.max_len as u8)?;
    // charset
    w.write_u16::<LittleEndian>(config.charset.len() as u16)?;
    w.write_all(&config.charset)?;
    // chain count
    w.write_u64::<LittleEndian>(chains.len() as u64)?;

    // chains: 16 bytes start + 16 bytes end each (u128 LE)
    for chain in chains.iter() {
        w.write_u128::<LittleEndian>(chain.start)?;
        w.write_u128::<LittleEndian>(chain.end)?;
    }
    w.flush()?;
    Ok(())
}

fn read_table(path: &Path) -> io::Result<(Config, Vec<Chain>)> {
    let mut r = BufReader::new(File::open(path)?);
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a rainbow table file",
        ));
    }
    let _version = r.read_u8()?;
    let algo = match r.read_u8()? {
        0 => HashAlgo::Md5,
        1 => HashAlgo::Sha1,
        2 => HashAlgo::Sha256,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown hash algo",
            ))
        }
    };
    let chain_len = r.read_u32::<LittleEndian>()?;
    let min_len = r.read_u8()? as usize;
    let max_len = r.read_u8()? as usize;
    let charset_len = r.read_u16::<LittleEndian>()? as usize;
    let mut charset = vec![0u8; charset_len];
    r.read_exact(&mut charset)?;
    let num_chains = r.read_u64::<LittleEndian>()?;

    let mut chains = Vec::with_capacity(num_chains as usize);
    for _ in 0..num_chains {
        let start = r.read_u128::<LittleEndian>()?;
        let end = r.read_u128::<LittleEndian>()?;
        chains.push(Chain { start, end });
    }

    let config = Config {
        charset,
        min_len,
        max_len,
        hash_algo: algo,
        chain_len,
        num_chains,
        output_dir: PathBuf::new(),
        max_storage_bytes: 0,
    };
    Ok((config, chains))
}

// ─── Lookup ─────────────────────────────────────────────────────────────────

fn lookup(hash_hex: &str, config: &Config, chains: &[Chain]) -> Option<Vec<u8>> {
    let hash_bytes = hex_to_bytes(hash_hex)?;
    if hash_bytes.len() != config.hash_algo.hash_len() {
        eprintln!(
            "[!] hash length mismatch: got {} bytes, expected {} for {}",
            hash_bytes.len(),
            config.hash_algo.hash_len(),
            config.hash_algo.name()
        );
        return None;
    }

    let space = space_size(config.charset.len() as u64, config.min_len, config.max_len);

    // for each possible chain position (from end backwards)
    for start_pos in (0..config.chain_len).rev() {
        // walk from the target hash through remaining reduction/hash steps
        let mut current = reduce(&hash_bytes, start_pos, space);
        for pos in (start_pos + 1)..config.chain_len {
            let pt = index_to_plaintext(current, &config.charset, config.min_len, config.max_len);
            let h = config.hash_algo.hash(&pt);
            current = reduce(&h, pos, space);
        }

        // binary search for this endpoint
        if let Ok(idx) = chains.binary_search_by_key(&current, |c| c.end) {
            // found a candidate chain - replay it to find the actual plaintext
            let mut replay = chains[idx].start;
            for pos in 0..config.chain_len {
                let pt =
                    index_to_plaintext(replay, &config.charset, config.min_len, config.max_len);
                let h = config.hash_algo.hash(&pt);
                if h == hash_bytes {
                    return Some(pt);
                }
                replay = reduce(&h, pos, space);
            }
        }
    }
    None
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

// ─── Hardware Detection ─────────────────────────────────────────────────────

fn detect_hardware() {
    let mut sys = System::new_all();
    sys.refresh_all();

    println!("\n{}", "=".repeat(60));
    println!("  HARDWARE DETECTION");
    println!("{}", "=".repeat(60));

    // CPU
    let cpus = sys.cpus();
    if let Some(cpu) = cpus.first() {
        println!(
            "  CPU: {} ({} cores / {} threads)",
            cpu.brand().trim(),
            num_cpus::get_physical(),
            num_cpus::get()
        );
    }

    // RAM
    let total_ram_gb = sys.total_memory() as f64 / 1_073_741_824.0;
    let avail_ram_gb = sys.available_memory() as f64 / 1_073_741_824.0;
    println!(
        "  RAM: {:.1} GB total, {:.1} GB available",
        total_ram_gb, avail_ram_gb
    );

    // GPU detection (best-effort via lspci or nvidia-smi)
    println!("  GPU: {}", detect_gpu());

    // per-core hash speed estimate
    println!(
        "  Hash speed (est, per core): {}",
        HashAlgo::hashes_per_sec_estimate()
    );
    println!("{}", "=".repeat(60));
}

fn detect_gpu() -> String {
    // try nvidia-smi first
    if let Ok(output) = std::process::Command::new("nvidia-smi")
        .arg("--query-gpu=name,memory.total")
        .arg("--format=csv,noheader,nounits")
        .output()
    {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout);
            let s = s.trim();
            if !s.is_empty() {
                return s.lines().next().unwrap_or("NVIDIA (unknown)").to_string();
            }
        }
    }
    // fallback: lspci
    if let Ok(output) = std::process::Command::new("lspci").output() {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout);
            for line in s.lines() {
                let lower = line.to_lowercase();
                if lower.contains("vga") || lower.contains("3d") || lower.contains("display") {
                    return line
                        .split(':')
                        .last()
                        .unwrap_or("Unknown")
                        .trim()
                        .to_string();
                }
            }
        }
    }
    "No dedicated GPU detected (CPU-only mode)".to_string()
}

// ─── Interactive Setup ──────────────────────────────────────────────────────

fn prompt(msg: &str) -> String {
    print!("{}", msg);
    io::stdout().flush().unwrap();
    let mut buf = String::new();
    io::stdin().lock().read_line(&mut buf).unwrap();
    buf.trim().to_string()
}

fn choose_charset() -> Vec<u8> {
    println!("\n  Charset options:");
    println!("    1) a-z                      (26 chars)");
    println!("    2) a-z 0-9                  (36 chars)");
    println!("    3) a-z 0-9 - @ .            (39 chars)");
    println!("    4) a-z A-Z 0-9              (62 chars)");
    println!("    5) a-z A-Z 0-9 !@#$%^&*     (70 chars)");
    println!("    6) Full printable ASCII      (95 chars)");
    println!("    7) Custom (enter your own)");

    loop {
        let choice = prompt("\n  Select charset [1-7]: ");
        match choice.as_str() {
            "1" => return (b'a'..=b'z').collect(),
            "2" => {
                let mut cs: Vec<u8> = (b'a'..=b'z').collect();
                cs.extend(b'0'..=b'9');
                return cs;
            }
            "3" => {
                let mut cs: Vec<u8> = (b'a'..=b'z').collect();
                cs.extend(b'0'..=b'9');
                cs.extend_from_slice(b"-@.");
                return cs;
            }
            "4" => {
                let mut cs: Vec<u8> = (b'a'..=b'z').collect();
                cs.extend(b'A'..=b'Z');
                cs.extend(b'0'..=b'9');
                return cs;
            }
            "5" => {
                let mut cs: Vec<u8> = (b'a'..=b'z').collect();
                cs.extend(b'A'..=b'Z');
                cs.extend(b'0'..=b'9');
                cs.extend_from_slice(b"!@#$%^&*");
                return cs;
            }
            "6" => return (32u8..=126).collect(),
            "7" => {
                let custom = prompt("  Enter your charset characters: ");
                let bytes: Vec<u8> = custom.bytes().collect();
                if bytes.is_empty() {
                    println!("  [!] Empty charset, try again.");
                    continue;
                }
                // deduplicate preserving order
                let mut seen = [false; 256];
                let mut deduped = Vec::new();
                for b in bytes {
                    if !seen[b as usize] {
                        seen[b as usize] = true;
                        deduped.push(b);
                    }
                }
                println!("  Using {} unique characters.", deduped.len());
                return deduped;
            }
            _ => println!("  [!] Invalid choice."),
        }
    }
}

fn choose_hash() -> HashAlgo {
    println!("\n  Hash algorithm:");
    println!("    1) MD5       (fastest, 128-bit)");
    println!("    2) SHA-1     (fast, 160-bit)");
    println!("    3) SHA-256   (slower, 256-bit)");
    loop {
        let choice = prompt("\n  Select algorithm [1-3]: ");
        match choice.as_str() {
            "1" => return HashAlgo::Md5,
            "2" => return HashAlgo::Sha1,
            "3" => return HashAlgo::Sha256,
            _ => println!("  [!] Invalid choice."),
        }
    }
}

fn format_bytes(b: u128) -> String {
    if b < 1024 {
        format!("{} B", b)
    } else if b < 1_048_576 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else if b < 1_073_741_824 {
        format!("{:.1} MB", b as f64 / 1_048_576.0)
    } else if b < 1_099_511_627_776 {
        format!("{:.2} GB", b as f64 / 1_073_741_824.0)
    } else {
        format!("{:.2} TB", b as f64 / 1_099_511_627_776.0)
    }
}

fn format_duration(secs: f64) -> String {
    if secs < 60.0 {
        format!("{:.1}s", secs)
    } else if secs < 3600.0 {
        format!("{:.1} min", secs / 60.0)
    } else if secs < 86400.0 {
        format!("{:.1} hours", secs / 3600.0)
    } else {
        format!("{:.1} days", secs / 86400.0)
    }
}

fn format_number(n: u128) -> String {
    if n < 1_000 {
        format!("{}", n)
    } else if n < 1_000_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else if n < 1_000_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n < 1_000_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else {
        format!("{:.2}T", n as f64 / 1_000_000_000_000.0)
    }
}

fn estimate_and_confirm(config: &Config) -> bool {
    let charset_len = config.charset.len() as u64;
    let space = space_size(charset_len, config.min_len, config.max_len);

    // chain bytes: 32 bytes per chain (two u128s) + header ~overhead
    let chain_bytes = config.num_chains as u128 * 32;
    let header_bytes = 20 + config.charset.len() as u128;
    let total_bytes = chain_bytes + header_bytes;

    // hash operations: num_chains * chain_len
    let total_ops = config.num_chains as u128 * config.chain_len as u128;

    // rough per-core hash rate
    let rate_per_core: f64 = match config.hash_algo {
        HashAlgo::Md5 => 50_000_000.0,
        HashAlgo::Sha1 => 30_000_000.0,
        HashAlgo::Sha256 => 15_000_000.0,
    };
    let cores = num_cpus::get() as f64;
    let total_rate = rate_per_core * cores;
    let est_secs = total_ops as f64 / total_rate;

    // coverage: probability of cracking a random hash from this space
    // using m chains of length t over space N: P ~ 1 - (1 - 1/N)^(m*t)
    // simplified: P ~ (m * t) / N when m*t << N
    let mt = config.num_chains as f64 * config.chain_len as f64;
    let coverage = if space > 0 {
        let ratio = mt / space as f64;
        if ratio > 1.0 {
            // saturate at ~86% due to chain merges (birthday paradox)
            1.0 - (-ratio).exp()
        } else {
            ratio
        }
    } else {
        0.0
    };

    println!("\n{}", "=".repeat(60));
    println!("  TABLE ESTIMATE");
    println!("{}", "=".repeat(60));
    println!("  Charset:      {} chars", charset_len);
    println!("  Lengths:      {} to {}", config.min_len, config.max_len);
    println!("  Search space: {} plaintexts", space);
    println!("  Algorithm:    {}", config.hash_algo.name());
    println!("  Chain length: {}", config.chain_len);
    println!("  Chains:       {}", config.num_chains);
    println!("  Table size:   {}", format_bytes(total_bytes));
    println!("  Hash ops:     {}", total_ops);
    println!(
        "  Est. time:    {} ({} cores @ {:.0}M H/s each)",
        format_duration(est_secs),
        cores as u32,
        rate_per_core / 1_000_000.0
    );
    println!("  Coverage:     {:.4}%", coverage * 100.0);

    // coverage quality assessment
    if coverage >= 0.50 {
        println!("  Quality:      GOOD - will crack most hashes in this space");
    } else if coverage >= 0.10 {
        println!("  Quality:      MODERATE - will crack some hashes");
    } else if coverage >= 0.01 {
        println!(
            "  Quality:      LOW - will miss most hashes (~{:.0}% miss rate)",
            (1.0 - coverage) * 100.0
        );
    } else {
        println!("  Quality:      NEGLIGIBLE - effectively useless for cracking");
        println!("                Consider: fewer chars, shorter length, or more storage");
    }

    if total_bytes > config.max_storage_bytes as u128 {
        println!(
            "\n  [!] WARNING: table ({}) exceeds your storage limit ({})!",
            format_bytes(total_bytes),
            format_bytes(config.max_storage_bytes as u128)
        );
    }
    println!("{}", "=".repeat(60));

    let answer = prompt("\n  Proceed with generation? [y/n]: ");
    answer.eq_ignore_ascii_case("y")
}

// ─── Main ───────────────────────────────────────────────────────────────────

fn main() {
    println!("\n  =============================================");
    println!("     RAINBOW TABLE GENERATOR v0.2.0");
    println!("     CPU-parallel | educational tool");
    println!("  =============================================");

    // 1. Hardware detection
    detect_hardware();

    // 2. Mode selection
    println!("\n  Mode:");
    println!("    1) Generate a new rainbow table");
    println!("    2) Crack a hash using an existing table");
    let mode = prompt("\n  Select mode [1-2]: ");

    if mode == "2" {
        crack_mode();
        return;
    }

    // 3. Storage
    let output_dir = prompt("\n  Output directory [default: ./tables]: ");
    let output_dir = if output_dir.is_empty() {
        PathBuf::from("./tables")
    } else {
        PathBuf::from(&output_dir)
    };
    fs::create_dir_all(&output_dir).expect("failed to create output directory");

    let max_storage = loop {
        let s = prompt("  Max storage to use (e.g. 500MB, 10GB, 1TB): ");
        if let Some(bytes) = parse_storage(&s) {
            break bytes;
        }
        println!("  [!] Could not parse. Use format like: 500MB, 10GB, 1TB");
    };

    // 4. Charset
    let charset = choose_charset();

    // 5. Length range
    let min_len: usize = loop {
        let s = prompt("\n  Minimum plaintext length [default: 1]: ");
        if s.is_empty() {
            break 1;
        }
        if let Ok(v) = s.parse() {
            if v >= 1 {
                break v;
            }
        }
        println!("  [!] Enter a positive integer.");
    };
    let max_len: usize = loop {
        let s = prompt(&format!(
            "  Maximum plaintext length [default: {}]: ",
            min_len + 5
        ));
        if s.is_empty() {
            break min_len + 5;
        }
        if let Ok(v) = s.parse() {
            if v >= min_len {
                break v;
            }
        }
        println!("  [!] Must be >= min length ({}).", min_len);
    };

    // 6. Hash algorithm
    let hash_algo = choose_hash();

    // 7. Compute optimal chain parameters — storage-budget-driven
    let space = space_size(charset.len() as u64, min_len, max_len);
    let max_chains = max_storage / 32; // 32 bytes per chain entry

    // hash rate for time estimates
    let rate_per_core: f64 = match hash_algo {
        HashAlgo::Md5 => 50_000_000.0,
        HashAlgo::Sha1 => 30_000_000.0,
        HashAlgo::Sha256 => 15_000_000.0,
    };
    let cores = num_cpus::get() as f64;
    let total_rate = rate_per_core * cores;

    // Strategy: fill the storage budget optimally.
    // For a space of N, with storage for M chains, optimal chain length t
    // balances lookup time vs coverage. Classic: t = sqrt(N / M) when M < sqrt(N).
    // But we also cap by a max generation time the user might tolerate.
    //
    // Step 1: chain_len = sqrt(space / max_chains), clamped to [100, 500_000]
    // Step 2: num_chains = max_chains (fill the budget)
    // Step 3: estimate time; if > 7 days, reduce num_chains to fit 7 days
    // Step 4: show coverage and warn if negligible

    let auto_chain_len = {
        let ideal = (space as f64 / max_chains as f64).sqrt();
        (ideal as u32).clamp(100, 500_000)
    };

    // coverage and time preview before asking
    let preview_ops = max_chains as f64 * auto_chain_len as f64;
    let preview_secs = preview_ops / total_rate;
    let preview_coverage = {
        let ratio = (max_chains as f64 * auto_chain_len as f64) / space as f64;
        if ratio > 1.0 {
            1.0 - (-ratio).exp()
        } else {
            ratio
        }
    };

    println!("\n{}", "-".repeat(60));
    println!("  SPACE ANALYSIS");
    println!("{}", "-".repeat(60));
    println!("  Search space:    {} plaintexts", format_number(space));
    println!(
        "  Storage budget:  {} ({} max chains)",
        format_bytes(max_storage as u128),
        format_number(max_chains as u128)
    );
    println!("  If we fill budget with chain_len={}:", auto_chain_len);
    println!(
        "    Table size:    {}",
        format_bytes(max_chains as u128 * 32)
    );
    println!("    Est. time:     {}", format_duration(preview_secs));
    println!("    Coverage:      {:.4}%", preview_coverage * 100.0);

    if preview_coverage < 0.01 {
        println!("\n  [!] WARNING: coverage is under 1% even using your full storage budget.");
        println!("      This search space may be too large for effective rainbow tables.");
        println!("      Consider: smaller charset, shorter max length, or more storage.");
        println!(
            "      (For perspective, 50%+ coverage needs ~{} of table storage)",
            format_bytes((space as f64 * 32.0 / auto_chain_len as f64 * 0.7) as u128)
        );
    } else if preview_coverage < 0.10 {
        println!("\n  [*] NOTE: coverage is under 10%. Table will work but miss most hashes.");
    }
    println!("{}", "-".repeat(60));

    println!(
        "\n  Suggested chain length: {} (balanced for your storage budget)",
        auto_chain_len
    );
    let chain_len: u32 = loop {
        let s = prompt(&format!("  Chain length [default: {}]: ", auto_chain_len));
        if s.is_empty() {
            break auto_chain_len;
        }
        if let Ok(v) = s.parse() {
            if v >= 10 {
                break v;
            }
        }
        println!("  [!] Minimum chain length is 10.");
    };

    // Recalculate max chains for chosen chain_len, capped by 7-day time limit
    let max_time_secs: f64 = 7.0 * 86400.0; // 7 days
    let max_chains_by_time = (max_time_secs * total_rate / chain_len as f64) as u64;
    let effective_max = max_chains.min(max_chains_by_time);

    // Default: fill the budget (or time cap, whichever is lower)
    let auto_chains = effective_max.max(1000);

    let coverage_at_auto = {
        let ratio = (auto_chains as f64 * chain_len as f64) / space as f64;
        if ratio > 1.0 {
            1.0 - (-ratio).exp()
        } else {
            ratio
        }
    };
    let time_at_auto = (auto_chains as f64 * chain_len as f64) / total_rate;

    println!(
        "\n  Suggested chain count: {} (fills {})",
        format_number(auto_chains as u128),
        if effective_max == max_chains {
            "storage budget"
        } else {
            "7-day time cap"
        }
    );
    println!(
        "    -> table: {}, time: {}, coverage: {:.4}%",
        format_bytes(auto_chains as u128 * 32),
        format_duration(time_at_auto),
        coverage_at_auto * 100.0
    );

    let num_chains: u64 = loop {
        let s = prompt(&format!("  Number of chains [default: {}]: ", auto_chains));
        if s.is_empty() {
            break auto_chains;
        }
        if let Ok(v) = s.parse() {
            if v >= 100 {
                break v;
            }
        }
        println!("  [!] Minimum 100 chains.");
    };

    let config = Config {
        charset,
        min_len,
        max_len,
        hash_algo,
        chain_len,
        num_chains,
        output_dir: output_dir.clone(),
        max_storage_bytes: max_storage,
    };

    // 8. Estimate and confirm
    if !estimate_and_confirm(&config) {
        println!("  Aborted.");
        return;
    }

    // 9. Generate!
    generate_table(&config);
}

fn generate_table(config: &Config) {
    let space = space_size(config.charset.len() as u64, config.min_len, config.max_len);
    let start_time = Instant::now();

    println!("\n  Generating {} chains...", config.num_chains);

    let pb = ProgressBar::new(config.num_chains);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta} remaining)")
            .unwrap()
            .progress_chars("##-"),
    );

    let completed = AtomicU64::new(0);

    // generate chains in parallel using rayon
    let chains: Vec<Chain> = (0..config.num_chains)
        .into_par_iter()
        .map(|_| {
            let mut rng = rand::thread_rng();
            let start_idx = if space <= u128::MAX {
                // random start in plaintext space
                let hi = rng.gen::<u64>() as u128;
                let lo = rng.gen::<u64>() as u128;
                ((hi << 64) | lo) % space
            } else {
                rng.gen::<u64>() as u128
            };

            let chain = generate_chain(start_idx, config, space);

            let prev = completed.fetch_add(1, Ordering::Relaxed);
            if prev % 10_000 == 0 {
                pb.set_position(prev);
            }
            chain
        })
        .collect();

    pb.finish_with_message("done");

    let gen_time = start_time.elapsed();
    let total_hashes = config.num_chains as u128 * config.chain_len as u128;
    let hash_rate = total_hashes as f64 / gen_time.as_secs_f64();

    println!("\n  Generation complete!");
    println!("  Time:      {:.2?}", gen_time);
    println!("  Hash rate: {:.2}M hashes/sec", hash_rate / 1_000_000.0);

    // write to disk
    let filename = format!(
        "rainbow_{}_{}_{}-{}_c{}_n{}.rbt",
        config.hash_algo.name().to_lowercase().replace('-', ""),
        config.charset.len(),
        config.min_len,
        config.max_len,
        config.chain_len,
        config.num_chains
    );
    let path = config.output_dir.join(&filename);

    println!("  Writing table to: {}", path.display());
    let mut chains = chains;
    write_table(&path, &mut chains, config).expect("failed to write table");

    let file_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    println!("  File size: {}", format_bytes(file_size as u128));
    println!("\n  Table saved successfully. Use mode 2 to crack hashes.\n");
}

fn crack_mode() {
    let table_path = prompt("\n  Path to rainbow table file (.rbt): ");
    let path = Path::new(&table_path);
    if !path.exists() {
        println!("  [!] File not found: {}", table_path);
        return;
    }

    println!("  Loading table...");
    let (config, chains) = read_table(path).expect("failed to read table");
    println!(
        "  Loaded {} chains ({}, charset {}, lengths {}-{}, chain_len {})",
        chains.len(),
        config.hash_algo.name(),
        config.charset.len(),
        config.min_len,
        config.max_len,
        config.chain_len
    );

    loop {
        let hash_hex = prompt("\n  Enter hash to crack (hex, or 'q' to quit): ");
        if hash_hex.eq_ignore_ascii_case("q") {
            break;
        }

        let start = Instant::now();
        match lookup(&hash_hex, &config, &chains) {
            Some(plaintext) => {
                println!(
                    "  [+] CRACKED in {:.3?}: {}",
                    start.elapsed(),
                    String::from_utf8_lossy(&plaintext)
                );
            }
            None => {
                println!(
                    "  [-] Not found in table ({:.3?}). Plaintext may be outside the table's space.",
                    start.elapsed()
                );
            }
        }
    }
}

fn parse_storage(s: &str) -> Option<u64> {
    let s = s.trim().to_uppercase();
    let (num_str, multiplier) = if s.ends_with("TB") {
        (&s[..s.len() - 2], 1_099_511_627_776u64)
    } else if s.ends_with("GB") {
        (&s[..s.len() - 2], 1_073_741_824u64)
    } else if s.ends_with("MB") {
        (&s[..s.len() - 2], 1_048_576u64)
    } else if s.ends_with("KB") {
        (&s[..s.len() - 2], 1024u64)
    } else {
        return None;
    };

    num_str
        .trim()
        .parse::<f64>()
        .ok()
        .map(|n| (n * multiplier as f64) as u64)
}

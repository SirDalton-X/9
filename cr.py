#!/usr/bin/env python3
"""
solve_real_rng_full.py
Brute-forcer for "Real Number Generator" CTF challenge.

How it works:
 - Recover first KLEN bytes of keystream from known plaintext "The flag is: "
 - Use a fast float-based PRNG simulation to filter seeds quickly.
 - Verify passing candidates exactly with Decimal (prec=28) as in chal.py.
 - Multi-process friendly; supports chunked ranges so you can distribute jobs.

Usage examples:
  # run on single machine with 8 processes scanning whole 48-bit space (will run until found)
  python3 solve_real_rng_full.py --procs 8

  # scan only a chunk (useful for distributed runs)
  python3 solve_real_rng_full.py --procs 4 --start 0 --end 281474976710656

  # quick test on small range
  python3 solve_real_rng_full.py --procs 4 --start 0 --end 1000000
"""

import argparse, math, struct, hashlib, sys, time
from decimal import Decimal as D, getcontext
from multiprocessing import Process, Value, Lock

# === configuration (ciphertext from challenge) ===
CT_HEX = "1040d2bac7d79358f28394ea658ed37a4aa13f3c1921415429c232034aa73c5431051d0e36d1dbf0ae5dbdf920eb1755f48a"
CIPHER = bytes.fromhex(CT_HEX)
PREFIX = b"The flag is: "
KLEN = len(PREFIX)
KS_FIRST = bytes(a ^ b for a,b in zip(CIPHER[:KLEN], PREFIX))
MAX_SEED = 2**48  # seeds are in [0, 2^48-1]

# Decimal precision to match chal.py
getcontext().prec = 28
DE = D(math.e)
DPI = D(math.pi)

# === fast filter: simulate rng using float (faster) ===
# Chal uses struct.pack('d', r) — we use little-endian '<d' which matches typical x86 output.
def fast_keystream_first_bytes_float(seed_int, nbytes):
    out = bytearray()
    state = float(seed_int)
    # loop until we produce nbytes
    while len(out) < nbytes:
        # state update: state = e * state % pi
        # use math.fmod for float modulus
        state = math.fmod(math.e * state, math.pi)
        # r = sqrt(abs(sin(state) + cos(state)))
        r = math.sqrt(abs(math.sin(state) + math.cos(state)))
        out.extend(struct.pack('<d', r))
    return bytes(out[:nbytes])

# === exact simulation using Decimal to match chal.py exactly ===
def exact_keystream_first_bytes_decimal(seed_int, nbytes):
    out = bytearray()
    state = D(int(seed_int))
    while len(out) < nbytes:
        state = DE * state % DPI
        # chal.py used math.sin(D(self.state)) which effectively converts Decimal -> float
        # so we use float(state) to mirror behavior
        r = math.sqrt(abs(math.sin(float(state)) + math.cos(float(state))))
        out.extend(struct.pack('<d', r))
    return bytes(out[:nbytes])

# === verify full candidate and extract flag ===
def verify_and_extract_flag(seed_int):
    # regenerate full keystream for ciphertext length using exact Decimal simulation
    out = bytearray()
    state = D(int(seed_int))
    while len(out) < len(CIPHER):
        state = DE * state % DPI
        r = math.sqrt(abs(math.sin(float(state)) + math.cos(float(state))))
        out.extend(struct.pack('<d', r))
    ks_full = bytes(out[:len(CIPHER)])
    # decrypt
    msg = bytes(a ^ b for a,b in zip(CIPHER, ks_full))
    if not msg.startswith(PREFIX):
        return None
    masked_flag = msg[len(PREFIX):]
    shake = hashlib.shake_256(str(seed_int).encode()).digest(len(masked_flag))
    flag = bytes(x ^ y for x,y in zip(masked_flag, shake))
    return flag

# === worker ===
def worker(pid, procs, start, end, counter, lock, found_flag):
    s = start + pid
    scanned_local = 0
    last_status = time.time()
    while s < end and not found_flag.value:
        # fast filter
        try:
            ks_fast = fast_keystream_first_bytes_float(s, KLEN)
        except Exception:
            s += procs
            continue
        if ks_fast == KS_FIRST:
            # candidate — do exact verification
            flag = verify_and_extract_flag(s)
            if flag is not None:
                with lock:
                    if not found_flag.value:
                        print("\n[+] FOUND seed =", s)
                        print("[+] FLAG:", flag)
                        found_flag.value = 1
                        return
        scanned_local += 1
        # update shared counter periodically
        if scanned_local & 0x3FFFF == 0:
            with lock:
                counter.value += scanned_local
                scanned_local = 0
                # quick status
                print(f"[pid {pid}] progress: counter={counter.value}, current s={s}")
            last_status = time.time()
        s += procs
    # push remaining local count
    if scanned_local:
        with lock:
            counter.value += scanned_local

# === argument parsing ===
def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--procs", type=int, default=4, help="number of parallel processes")
    p.add_argument("--start", type=int, default=0, help="start seed (inclusive)")
    p.add_argument("--end", type=int, default=MAX_SEED, help="end seed (exclusive)")
    return p.parse_args()

def main():
    args = parse_args()
    procs = max(1, args.procs)
    start = max(0, args.start)
    end = min(MAX_SEED, args.end)
    if start >= end:
        print("Invalid range")
        sys.exit(1)
    print(f"Searching seeds in [{start}, {end}) with {procs} processes...")
    counter = Value('Q', 0)
    found_flag = Value('b', 0)
    lock = Lock()
    workers = []
    t0 = time.time()
    for pid in range(procs):
        p = Process(target=worker, args=(pid, procs, start, end, counter, lock, found_flag))
        p.start()
        workers.append(p)
    try:
        while any(p.is_alive() for p in workers):
            time.sleep(5)
            with lock:
                scanned = counter.value
            elapsed = time.time() - t0
            rate = scanned / elapsed if elapsed > 0 else 0.0
            # show lightweight status
            print(f"[main] scanned={scanned} elapsed={int(elapsed)}s rate={rate:.1f} seeds/s found={found_flag.value}")
            if found_flag.value:
                # allow workers to exit
                break
        # join workers
        for p in workers:
            p.join(timeout=0.1)
    except KeyboardInterrupt:
        print("Interrupted, terminating workers...")
        for p in workers:
            p.terminate()
    if not found_flag.value:
        print("No seed found in range. Try increasing procs or scanning another chunk.")
    else:
        print("Done. Flag printed above.")

if __name__ == "__main__":
    main()

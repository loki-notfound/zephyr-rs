#!/usr/bin/env python3
"""Extract golden differential vectors for zephyr-rs.

The script uses only the Python standard library. It captures raw block and
transaction blobs from a live zephyrd RPC, a contiguous 900 header pricing
record window, a reserve info snapshot, deterministic wallet vectors derived by
the read-only C++ reference crypto code, and Djed vectors derived by a verbatim
port of the reference conversion functions.

Usage:
    python3 tools/extract_vectors.py
    python3 tools/extract_vectors.py --rpc https://zph-dev.parnote.org
    python3 tools/extract_vectors.py --mainnet-rpc https://node.example.org

The default output directory is ../vectors relative to this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ENCODED_BLOCK_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11]
ASSET_TAGS = ("ZPH", "ZSD", "ZRS", "ZYS")
USER_AGENT = "zephyr-ng-vector-extractor/0.1"
EXTRACTOR_VERSION = "0.1.0"


# ---------------------------------------------------------------------------
# Keccak-256 (the CryptoNote hash, not SHA3-256)
# ---------------------------------------------------------------------------

ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

ROTATIONS = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

MASK64 = (1 << 64) - 1


def _rol(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def _keccak_f1600(state: list[int]) -> None:
    for round_constant in ROUND_CONSTANTS:
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        delta = [
            columns[(x - 1) % 5] ^ _rol(columns[(x + 1) % 5], 1) for x in range(5)
        ]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= delta[x]

        rotated = [0] * 25
        for x in range(5):
            for y in range(5):
                rotated[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(
                    state[x + 5 * y], ROTATIONS[x][y]
                )

        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = (
                    rotated[x + 5 * y]
                    ^ ((~rotated[(x + 1) % 5 + 5 * y]) & rotated[(x + 2) % 5 + 5 * y])
                ) & MASK64
        state[0] ^= round_constant


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            value = int.from_bytes(block[lane * 8 : lane * 8 + 8], "little")
            state[lane] ^= value
        _keccak_f1600(state)
    return b"".join(lane.to_bytes(8, "little") for lane in state[:4])


# ---------------------------------------------------------------------------
# CryptoNote base58 and addresses
# ---------------------------------------------------------------------------


def varint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _encode_block(number: int, size: int) -> list[int]:
    out = [ALPHABET[0]] * size
    index = size - 1
    while number > 0:
        number, remainder = divmod(number, 58)
        out[index] = ALPHABET[remainder]
        index -= 1
    return out


def base58_encode(data: bytes) -> str:
    if not data:
        return ""
    full_blocks = len(data) // 8
    last_size = len(data) % 8
    out = [ALPHABET[0]] * (full_blocks * 11 + ENCODED_BLOCK_SIZES[last_size])
    for block in range(full_blocks):
        number = int.from_bytes(data[block * 8 : (block + 1) * 8], "big")
        out[block * 11 : (block + 1) * 11] = _encode_block(number, 11)
    if last_size:
        number = int.from_bytes(data[full_blocks * 8 :], "big")
        out[full_blocks * 11 :] = _encode_block(number, ENCODED_BLOCK_SIZES[last_size])
    return bytes(out).decode("ascii")


def encode_address(prefix: int, payload: bytes) -> str:
    body = varint(prefix) + payload
    checksum = keccak256(body)[:4]
    return base58_encode(body + checksum)


# ---------------------------------------------------------------------------
# RPC helpers
# ---------------------------------------------------------------------------


class Rpc:
    def __init__(self, base_url: str, timeout: int = 90):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _post(self, url: str, body: dict):
        encoded = json.dumps(body).encode()
        request = urllib.request.Request(
            url,
            data=encoded,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        )
        last_error = None
        for attempt in range(4):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.loads(response.read())
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                last_error = error
                time.sleep(1 + attempt)
        raise RuntimeError(f"RPC request failed: {last_error}")

    def json_rpc(self, method: str, params=None):
        body = {"jsonrpc": "2.0", "id": "zephyr-ng", "method": method}
        if params is not None:
            body["params"] = params
        response = self._post(f"{self.base_url}/json_rpc", body)
        if "result" not in response:
            raise RuntimeError(f"{method} failed: {response.get('error')}")
        return response["result"]

    def get_transactions(self, hashes: list[str]):
        response = self._post(
            f"{self.base_url}/get_transactions",
            {"txs_hashes": hashes, "decode_as_json": False},
        )
        if "txs" not in response:
            raise RuntimeError(f"get_transactions failed: {response.get('error')}")
        return response["txs"]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_hex(text: str) -> bytes:
    return bytes.fromhex(text)


def asset_tags(blob_hex: str) -> list[str]:
    lowered = blob_hex.lower()
    return [tag for tag in ASSET_TAGS if tag.encode().hex() in lowered]


def classify(tags: list[str]) -> str:
    if not tags:
        return "unknown"
    if len(tags) == 1:
        return f"standard_{tags[0].lower()}"
    return "conversion_" + "_".join(tag.lower() for tag in tags)


def metadata(info: dict, source: str) -> dict:
    network = info.get("nettype") or (
        "mainnet"
        if info.get("mainnet")
        else "testnet"
        if info.get("testnet")
        else "stagenet"
        if info.get("stagenet")
        else "unknown"
    )
    return {
        "source": source,
        "network": network,
        "tip_height": info.get("height", 0),
        "fetched_at_unix": int(time.time()),
        "extractor": EXTRACTOR_VERSION,
    }


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------


def fetch_headers(rpc: Rpc, start: int, end: int) -> list[dict]:
    if end - start + 1 > 900:
        raise ValueError("header window must not exceed 900 blocks")
    result = rpc.json_rpc(
        "get_block_headers_range", {"start_height": start, "end_height": end}
    )
    return result["headers"]


def fetch_block(rpc: Rpc, height: int) -> dict:
    result = rpc.json_rpc("get_block", {"height": height, "decode_as_json": False})
    block_json = json.loads(result["json"])
    block_json["hash"] = result.get("block_header", {}).get("hash") or block_json.get(
        "hash", ""
    )
    block_json["height"] = height
    return {"blob": result["blob"], "json": block_json}


def fetch_transactions(rpc: Rpc, hashes: list[str]) -> dict:
    captured = {}
    for start in range(0, len(hashes), 20):
        batch = hashes[start : start + 20]
        for tx in rpc.get_transactions(batch):
            tx_hash = tx.get("tx_hash")
            if not tx_hash:
                raise RuntimeError("get_transactions entry has no tx_hash")
            captured[tx_hash] = tx
    missing = [tx_hash for tx_hash in hashes if tx_hash not in captured]
    if missing:
        raise RuntimeError(f"missing transactions: {missing[:4]}")
    return captured


def capture_blocks(rpc: Rpc, heights: list[int]) -> tuple[dict[int, dict], dict[str, dict]]:
    blocks = {}
    transactions = {}
    for height in sorted(set(heights)):
        block = fetch_block(rpc, height)
        blocks[height] = block
        tx_hashes = block["json"].get("tx_hashes", [])
        if tx_hashes:
            transactions.update(fetch_transactions(rpc, tx_hashes))
    return blocks, transactions


def find_conversion_blocks(rpc: Rpc, scan_blocks: int, start_height: int) -> list[int]:
    """Scan backwards for blocks that contain multi-asset conversion transactions."""
    if scan_blocks <= 0:
        return []
    wanted = {
        ("ZPH", "ZSD"),
        ("ZPH", "ZRS"),
        ("ZSD", "ZYS"),
    }
    found = set()
    heights: list[int] = []
    end = start_height
    scanned = 0
    while end > 1 and scanned < scan_blocks and len(found) < len(wanted):
        start = max(1, end - 899)
        headers = fetch_headers(rpc, start, end)
        candidates = [header for header in headers if header.get("num_txes", 0) > 0]
        for candidate in reversed(candidates):
            scanned += 900 // max(1, len(candidates))
            block = fetch_block(rpc, candidate["height"])
            tx_hashes = block["json"].get("tx_hashes", [])
            if not tx_hashes:
                continue
            captured = fetch_transactions(rpc, tx_hashes)
            for tx_hash in tx_hashes:
                tags = tuple(asset_tags(captured[tx_hash]["as_hex"]))
                if len(tags) > 1:
                    heights.append(candidate["height"])
                    found.add(tags)
            if len(found) >= len(wanted):
                break
        print(
            f"  conversion scan at {start}-{end}: found {sorted(found)}",
            file=sys.stderr,
        )
        end = start - 1
    return heights


def parse_pricing_record(value):
    if isinstance(value, dict):
        return value
    raw = bytes.fromhex(value)
    fields = [int.from_bytes(raw[index * 8 : index * 8 + 8], "little") for index in range(len(raw) // 8)]
    record = {
        "spot": 0,
        "moving_average": 0,
        "stable": 0,
        "stable_ma": 0,
        "reserve": 0,
        "reserve_ma": 0,
        "reserve_ratio": 0,
        "reserve_ratio_ma": 0,
        "yield_price": 0,
        "timestamp": 0,
        "signature": "00" * 64,
    }
    if len(raw) == 144:
        (
            record["spot"],
            record["moving_average"],
            record["stable"],
            record["stable_ma"],
            record["reserve"],
            record["reserve_ma"],
            record["reserve_ratio"],
            record["reserve_ratio_ma"],
            record["yield_price"],
            record["timestamp"],
        ) = fields[:10]
        record["signature"] = raw[80:144].hex()
    elif len(raw) == 136:
        (
            record["spot"],
            record["moving_average"],
            record["stable"],
            record["stable_ma"],
            record["reserve"],
            record["reserve_ma"],
            record["reserve_ratio"],
            record["reserve_ratio_ma"],
            record["timestamp"],
        ) = fields[:9]
        record["signature"] = raw[72:136].hex()
    elif len(raw) == 120:
        (
            record["spot"],
            record["moving_average"],
            record["stable"],
            record["stable_ma"],
            record["reserve"],
            record["reserve_ma"],
            record["timestamp"],
        ) = fields[:7]
        record["signature"] = raw[56:120].hex()
    elif len(raw) != 24:
        raise ValueError(f"unexpected pricing record size {len(raw)}")
    return record


def build_blocks_file(info, source, blocks, transactions):
    entries = []
    for height in sorted(blocks):
        block = blocks[height]
        blob = parse_hex(block["blob"])
        entries.append(
            {
                "height": height,
                "hash": block["json"].get("hash", ""),
                "blob": block["blob"],
                "json": json.dumps(block["json"], sort_keys=True, separators=(",", ":")),
                "blob_sha256": sha256_hex(blob),
                "tx_hashes": block["json"].get("tx_hashes", []),
                "pricing_record": parse_pricing_record(
                    block["json"]["pricing_record"]
                ),
            }
        )
    return {"metadata": metadata(info, source), "blocks": entries}


def build_txs_file(info, source, transactions):
    entries = []
    for tx_hash in sorted(transactions):
        tx = transactions[tx_hash]
        blob = parse_hex(tx["as_hex"])
        tags = asset_tags(tx["as_hex"])
        entries.append(
            {
                "tx_hash": tx_hash,
                "block_height": tx.get("block_height", 0),
                "block_timestamp": tx.get("block_timestamp", 0),
                "as_hex": tx["as_hex"],
                "blob_sha256": sha256_hex(blob),
                "kind": classify(tags),
                "asset_tags": tags,
            }
        )
    return {"metadata": metadata(info, source), "transactions": entries}


def build_ma_window(info, source, headers, reserve_info):
    return {
        "metadata": metadata(info, source),
        "start_height": headers[0]["height"],
        "end_height": headers[-1]["height"],
        "headers": headers,
        "reserve_info": reserve_info,
    }


# ---------------------------------------------------------------------------
# Wallet vectors
# ---------------------------------------------------------------------------


def run_wallet_generator(reference: Path, tools: Path) -> dict:
    crypto = reference / "src" / "crypto"
    epee = reference / "contrib" / "epee" / "include"
    sources = [
        tools / "gen_wallet_vectors.cpp",
        crypto / "crypto-ops.c",
        crypto / "keccak.c",
        crypto / "crypto-ops-data.c",
    ]
    for source in sources:
        if not source.exists():
            raise SystemExit(f"reference source missing: {source}")
    with tempfile.TemporaryDirectory() as directory:
        binary = Path(directory) / "gen_wallet_vectors"
        command = [
            "g++",
            "-std=c++17",
            "-O2",
            f"-I{crypto}",
            f"-I{epee}",
            *map(str, sources),
            "-o",
            str(binary),
        ]
        subprocess.run(command, check=True)
        output = subprocess.check_output([str(binary)], text=True)
    return json.loads(output)


def build_wallet_file(info, source, reference: Path, tools: Path):
    raw = run_wallet_generator(reference, tools)
    network = raw.get("network") or "mainnet"
    spend_public = raw["spend_public"]
    view_public = raw["view_public"]

    # Prefix values are pinned to mainnet. They are cross-checked by the
    # zephyr-primitives test suite against cryptonote_config.h.
    standard_prefix = 0x6241D18C0
    integrated_prefix = 0xC4F7D18C0
    subaddress_prefix = 0x8DD58C0

    standard_payload = parse_hex(spend_public) + parse_hex(view_public)
    subaddresses = []
    for item in raw["subaddresses"]:
        payload = parse_hex(item["spend_public"]) + parse_hex(item["view_public"])
        subaddresses.append(
            {
                "major": item["major"],
                "minor": item["minor"],
                "spend_public": item["spend_public"],
                "view_public": item["view_public"],
                "address": encode_address(subaddress_prefix, payload),
            }
        )

    payment_id = "0102030405060708"
    integrated_payload = standard_payload + parse_hex(payment_id)

    return {
        "metadata": metadata(info, source),
        "network": network,
        "spend_secret": raw["spend_secret"],
        "view_secret": raw["view_secret"],
        "spend_public": spend_public,
        "view_public": view_public,
        "standard_address": encode_address(standard_prefix, standard_payload),
        "subaddresses": subaddresses,
        "integrated_addresses": [
            {
                "payment_id": payment_id,
                "address": encode_address(integrated_prefix, integrated_payload),
            }
        ],
        "tx_key": {"tx_secret": raw["tx_secret"], "tx_public": raw["tx_public"]},
        "primary_outputs": raw["primary_outputs"],
        "subaddress_outputs": raw["subaddress_outputs"],
        "ecdh_outputs": raw.get("ecdh_outputs", []),
    }


# ---------------------------------------------------------------------------
# Djed vectors
# ---------------------------------------------------------------------------


def run_djed_generator(tools: Path) -> list[dict]:
    source = tools / "gen_djed_vectors.cpp"
    with tempfile.TemporaryDirectory() as directory:
        binary = Path(directory) / "gen_djed_vectors"
        subprocess.run(
            ["g++", "-std=c++17", "-O2", str(source), "-o", str(binary)], check=True
        )
        output = subprocess.check_output([str(binary)], text=True)
    return json.loads(output)


def build_djed_file(info, source, tools: Path):
    return {
        "metadata": metadata(info, source),
        "scenarios": run_djed_generator(tools),
    }


# ---------------------------------------------------------------------------
# Optional mainnet transition capture
# ---------------------------------------------------------------------------


MAINNET_TRANSITION_HEIGHTS = [
    2000,
    89300,
    294000,
    295000,
    360000,
    433000,
    481500,
    508000,
    511000,
    536000,
]


def build_mainnet_transitions(info, source, rpc: Rpc):
    heights = []
    for height in MAINNET_TRANSITION_HEIGHTS:
        heights.extend([max(1, height - 1), height])
    blocks, transactions = capture_blocks(rpc, heights)
    return {
        "metadata": metadata(info, source),
        "blocks": build_blocks_file(info, source, blocks, transactions)["blocks"],
        "transactions": build_txs_file(info, source, transactions)["transactions"],
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", default="https://zph-dev.parnote.org")
    parser.add_argument("--mainnet-rpc", default=os.environ.get("ZEPHYR_MAINNET_RPC_URL"))
    parser.add_argument(
        "--reference",
        default=str(Path(__file__).resolve().parent.parent / ".." / "reference" / "zephyr"),
    )
    parser.add_argument(
        "--output",
        default=str(Path(__file__).resolve().parent.parent / "vectors"),
    )
    parser.add_argument("--conversion-scan-blocks", type=int, default=6000)
    parser.add_argument("--window", type=int, default=900)
    args = parser.parse_args()

    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    tools = Path(__file__).resolve().parent
    reference = Path(args.reference).resolve()
    rpc = Rpc(args.rpc)

    print(f"capturing from {rpc.base_url}", file=sys.stderr)
    info = rpc.json_rpc("get_info")
    tip = int(info["height"])
    print(f"tip height {tip}", file=sys.stderr)

    end_height = max(1, tip - 2)
    start_height = max(1, end_height - (args.window - 1))
    headers = fetch_headers(rpc, start_height, end_height)
    if len(headers) != args.window:
        raise SystemExit(f"expected {args.window} headers, got {len(headers)}")

    tx_heights = [header["height"] for header in headers if header["num_txes"] > 0]
    print(f"window {start_height}-{end_height}: {len(tx_heights)} tx blocks", file=sys.stderr)

    conversion_heights = find_conversion_blocks(
        rpc, args.conversion_scan_blocks, start_height - 1
    )
    print(f"conversion blocks: {sorted(set(conversion_heights))}", file=sys.stderr)

    selected_heights = sorted(
        set(tx_heights)
        | set(conversion_heights)
        | {start_height, end_height, tip}
    )
    blocks, transactions = capture_blocks(rpc, selected_heights)

    blocks_file = build_blocks_file(info, rpc.base_url, blocks, transactions)
    txs_file = build_txs_file(info, rpc.base_url, transactions)
    reserve_info = rpc.json_rpc("get_reserve_info")
    ma_file = build_ma_window(info, rpc.base_url, headers, reserve_info)
    wallet_file = build_wallet_file(info, rpc.base_url, reference, tools)
    djed_file = build_djed_file(info, rpc.base_url, tools)

    files = {
        "devnet_blocks.json": blocks_file,
        "devnet_txs.json": txs_file,
        "devnet_ma_window.json": ma_file,
        "wallet_vectors.json": wallet_file,
        "djed_vectors.json": djed_file,
    }

    if args.mainnet_rpc:
        print(f"capturing mainnet transitions from {args.mainnet_rpc}", file=sys.stderr)
        mainnet = build_mainnet_transitions(info, args.mainnet_rpc, Rpc(args.mainnet_rpc))
        files["mainnet_hf_transitions.json"] = mainnet

    for name, payload in files.items():
        path = output / name
        path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"wrote {path}", file=sys.stderr)

    checksum_lines = []
    for name in sorted(files):
        digest = sha256_hex((output / name).read_bytes())
        checksum_lines.append(f"{digest}  {name}")
    (output / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    print(f"wrote {output / 'SHA256SUMS'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

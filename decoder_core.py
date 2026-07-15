"""Core EVM event log decoder library."""

import json
import re
from typing import Any, Dict, List, Optional, Tuple, Union

from web3 import Web3
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_utils import keccak, to_checksum_address

import requests

FOURBYTE_URL = "https://www.4byte.directory/api/v1/signatures/?hex_signature={}"

# --- Known event signatures with indexed param info ---
# Format: topic0 -> (signature_string, [(type, indexed, name), ...])
_KNOWN_EVENT_DEFS = [
    # ERC-20 Transfer
    {
        "sig": "Transfer(address indexed from, address indexed to, uint256 value)",
        "topic0": "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
    },
    # ERC-20 Approval
    {
        "sig": "Approval(address indexed owner, address indexed spender, uint256 value)",
        "topic0": "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
    },
    # ERC-721 ApprovalForAll
    {
        "sig": "ApprovalForAll(address indexed owner, address indexed operator, bool approved)",
        "topic0": "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31",
    },
    # Uniswap V2 Swap
    {
        "sig": "Swap(address indexed sender, uint256 amount0In, uint256 amount1In, uint256 amount0Out, uint256 amount1Out, address indexed to)",
        "topic0": "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822",
    },
    # Uniswap V2 Sync
    {
        "sig": "Sync(uint112 reserve0, uint112 reserve1)",
        "topic0": "0x1c411e9a96e071241c2f21f7726b17ae89e3cab4c78be50e062b03a9fffbbad1",
    },
    # Uniswap V2 Burn
    {
        "sig": "Burn(address indexed sender, uint256 amount0, uint256 amount1, address indexed to)",
        "topic0": "0xdccd412f0b1252819cb1fd330b93224ca42612892bb3f4f789976e6d81936496",
    },
    # Uniswap V2 Mint
    {
        "sig": "Mint(address indexed sender, uint256 amount0, uint256 amount1)",
        "topic0": "0x4c209b5fc8ad50758f13e2e1088ba56a560dff690a1c6fef26394f4c03821c4f",
    },
    # Uniswap V3 Swap
    {
        "sig": "Swap(address indexed sender, address indexed recipient, int256 amount0, int256 amount1, uint160 sqrtPriceX96, uint128 liquidity, int24 tick)",
        "topic0": "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67",
    },
    # Uniswap V3 Mint
    {
        "sig": "Mint(address sender, address indexed owner, int24 indexed tickLower, int24 indexed tickUpper, uint128 amount, uint256 amount0, uint256 amount1)",
        "topic0": "0x7a53080ba414158be7ec69b987b5fb7d07dee101fe85488f0853ae16239d0bde",
    },
    # WETH Deposit
    {
        "sig": "Deposit(address indexed dst, uint256 wad)",
        "topic0": "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c",
    },
    # WETH Withdrawal
    {
        "sig": "Withdrawal(address indexed src, uint256 wad)",
        "topic0": "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65",
    },
    # OwnershipTransferred
    {
        "sig": "OwnershipTransferred(address indexed previousOwner, address indexed newOwner)",
        "topic0": "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0",
    },
    # PairCreated
    {
        "sig": "PairCreated(address indexed token0, address indexed token1, address pair, uint256)",
        "topic0": "0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9",
    },
    # TransferSingle (ERC-1155)
    {
        "sig": "TransferSingle(address indexed operator, address indexed from, address indexed to, uint256 id, uint256 value)",
        "topic0": "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62",
    },
]


def _build_lookups():
    """Build topic0->sig and sig->topic0 dicts from known defs."""
    topic0_to_sig_info = {}
    # Also keep simple topic0->signature string for backwards compat
    topic0_to_sig_str = {}

    for entry in _KNOWN_EVENT_DEFS:
        t0 = entry["topic0"].lower()
        sig = entry["sig"]
        topic0_to_sig_str[t0] = sig
        topic0_to_sig_info[t0] = sig

    return topic0_to_sig_info, topic0_to_sig_str


TOPIC0_TO_SIG_INFO, _SIMPLE_LOOKUP = _build_lookups()

# Also build simple lookup (no indexed keywords in signature)
KNOWN_EVENTS = {}
for entry in _KNOWN_EVENT_DEFS:
    t0 = entry["topic0"].lower()
    # Extract just the types: "Transfer(address indexed from, ...)" -> "Transfer(address,address,uint256)"
    sig = entry["sig"]
    name = sig.split("(")[0]
    params_part = sig[len(name) + 1:-1]
    types_only = []
    if params_part.strip():
        for p in params_part.split(","):
            parts = p.strip().split()
            types_only.append(parts[0])
    KNOWN_EVENTS[t0] = f"{name}({','.join(types_only)})"


def compute_topic0(signature: str) -> str:
    """Compute keccak256 topic0 from event signature string.

    Accepts either 'Transfer(address,address,uint256)' or
    'Transfer(address indexed from, address indexed to, uint256 value)'.
    """
    # Strip indexed keywords and param names for hashing
    name = signature.split("(")[0]
    params_part = signature[len(name) + 1:]
    if params_part.endswith(")"):
        params_part = params_part[:-1]

    types_only = []
    if params_part.strip():
        for p in params_part.split(","):
            parts = p.strip().split()
            types_only.append(parts[0])

    canonical = f"{name}({','.join(types_only)})"
    return "0x" + keccak(text=canonical).hex()


def topic0_to_sig(topic0: str, use_4byte: bool = True) -> Optional[str]:
    """Look up event signature from topic0 hash.

    Returns full signature with indexed info if known, e.g.
    'Transfer(address indexed from, address indexed to, uint256 value)'.
    Falls back to 4byte.directory (returns types-only format).
    """
    topic0 = topic0.lower().strip()
    if not topic0.startswith("0x"):
        topic0 = "0x" + topic0

    # Check known (full indexed info)
    if topic0 in TOPIC0_TO_SIG_INFO:
        return TOPIC0_TO_SIG_INFO[topic0]

    # Also check simple lookup
    if topic0 in _SIMPLE_LOOKUP:
        return _SIMPLE_LOOKUP[topic0]

    # Query 4byte.directory
    if use_4byte:
        try:
            resp = requests.get(
                FOURBYTE_URL.format(topic0),
                timeout=5,
                headers={"Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json()
                results = data.get("results", [])
                if results:
                    results.sort(key=lambda x: x.get("id", 0))
                    return results[0]["text_signature"]
        except Exception:
            pass

    return None


def parse_signature(sig: str) -> Tuple[str, List[Tuple[str, bool]]]:
    """Parse signature into (name, [(type, indexed), ...]).

    Handles:
      'Transfer(address,address,uint256)'
      'Transfer(address indexed from, address indexed to, uint256 value)'
      'Pause()'
    """
    sig = sig.strip()
    m = re.match(r"^(\w+)\((.*)\)$", sig)
    if not m:
        raise ValueError(f"Invalid signature format: {sig}")

    name = m.group(1)
    params_str = m.group(2).strip()

    if not params_str:
        return name, []

    params = []
    depth = 0
    current = ""
    for ch in params_str:
        if ch in "(<":
            depth += 1
            current += ch
        elif ch in ")>":
            depth -= 1
            current += ch
        elif ch == "," and depth == 0:
            params.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        params.append(current.strip())

    result = []
    for p in params:
        parts = p.split()
        indexed = False
        ptype = parts[0]
        for part in parts[1:]:
            if part == "indexed":
                indexed = True
                break
        result.append((ptype, indexed))

    return name, result


def normalize_type(t: str) -> str:
    """Normalize EVM type for eth_abi."""
    t = t.strip()
    aliases = {
        "uint": "uint256",
        "int": "int256",
        "byte": "bytes1",
    }
    return aliases.get(t, t)


def _decode_topic_value(type_str: str, topic_hex: str) -> Any:
    """Decode a single value from a 32-byte topic."""
    if not topic_hex.startswith("0x"):
        topic_hex = "0x" + topic_hex
    raw = bytes.fromhex(topic_hex[2:])
    norm = normalize_type(type_str)

    if norm == "address":
        return to_checksum_address("0x" + raw[-20:].hex())
    elif norm == "bool":
        return int.from_bytes(raw, "big") != 0
    elif norm.startswith("uint"):
        return int.from_bytes(raw, "big")
    elif norm.startswith("int"):
        bits_match = re.search(r"int(\d+)", norm)
        bits = int(bits_match.group(1)) if bits_match else 256
        val = int.from_bytes(raw, "big")
        if val >= (1 << (bits - 1)):
            val -= (1 << bits)
        return val
    elif norm.startswith("bytes"):
        return "0x" + raw.hex()
    elif norm == "string":
        try:
            return raw.rstrip(b"\x00").decode("utf-8")
        except Exception:
            return "0x" + raw.hex()
    else:
        return "0x" + raw.hex()


def _decode_data_value(type_str: str, value: Any) -> Any:
    """Format a decoded eth_abi value for display."""
    norm = normalize_type(type_str)
    if value is None:
        return None
    if norm == "address":
        try:
            return to_checksum_address(value)
        except Exception:
            return value
    elif norm.startswith("bytes"):
        if isinstance(value, bytes):
            return "0x" + value.hex()
        return value
    elif norm == "bool":
        return bool(value)
    elif norm in ("string",):
        return str(value)
    else:
        return int(value)


def decode_event(
    signature: str,
    topics: List[str],
    data_hex: str,
    contract_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Decode an event log given its signature, topics, and data.

    Args:
        signature: Full signature with indexed info, e.g.
            'Transfer(address indexed from, address indexed to, uint256 value)'
        topics: list of hex topic strings [topic0, topic1, ...]
        data_hex: hex string of non-indexed data
        contract_address: optional contract address

    Returns:
        dict with 'event_name', 'params' list of {name, type, indexed, value}
    """
    name, params = parse_signature(signature)

    indexed_params = [(i, t, idx) for i, (t, idx) in enumerate(params) if idx]
    non_indexed_params = [(i, t, idx) for i, (t, idx) in enumerate(params) if not idx]

    result_params = []

    # Decode indexed params from topics (topic1, topic2, ...)
    for param_idx, (i, ptype, indexed) in enumerate(indexed_params):
        topic_idx = param_idx + 1  # topic0 is the event sig
        if topic_idx < len(topics):
            value = _decode_topic_value(ptype, topics[topic_idx])
        else:
            value = None
        result_params.append({
            "name": f"param_{i}",
            "type": ptype,
            "indexed": True,
            "value": value,
        })

    # Decode non-indexed params from data
    if non_indexed_params:
        if data_hex and data_hex != "0x":
            if not data_hex.startswith("0x"):
                data_hex = "0x" + data_hex
            data_bytes = bytes.fromhex(data_hex[2:])
            non_indexed_types = [normalize_type(t) for _, t, _ in non_indexed_params]
            if data_bytes and non_indexed_types:
                try:
                    decoded_values = abi_decode(non_indexed_types, data_bytes)
                except Exception:
                    decoded_values = [None] * len(non_indexed_types)
            else:
                decoded_values = [None] * len(non_indexed_types)
        else:
            decoded_values = [None] * len(non_indexed_params)

        for j, (i, ptype, indexed) in enumerate(non_indexed_params):
            val = decoded_values[j] if j < len(decoded_values) else None
            result_params.append({
                "name": f"param_{i}",
                "type": ptype,
                "indexed": False,
                "value": _decode_data_value(ptype, val) if val is not None else val,
            })

    # Sort by original param order
    result_params.sort(key=lambda x: int(x["name"].split("_")[1]))

    return {
        "event_name": name,
        "contract_address": contract_address,
        "params": result_params,
        "signature": signature,
    }


def decode_log(
    topic0: str,
    topic1: Optional[str] = None,
    topic2: Optional[str] = None,
    topic3: Optional[str] = None,
    data: str = "0x",
    contract_address: Optional[str] = None,
    abi_file: Optional[str] = None,
    use_4byte: bool = True,
) -> Dict[str, Any]:
    """Decode a single log entry from raw hex values."""

    topics = [topic0]
    if topic1:
        topics.append(topic1)
    if topic2:
        topics.append(topic2)
    if topic3:
        topics.append(topic3)

    # If ABI file provided, use it to find matching event
    if abi_file:
        return _decode_with_abi(abi_file, topics, data, contract_address)

    # Look up signature
    sig = topic0_to_sig(topic0, use_4byte=use_4byte)
    if not sig:
        return {
            "event_name": "Unknown",
            "contract_address": contract_address,
            "params": [],
            "signature": None,
            "topic0": topic0,
            "error": "Unknown event signature",
        }

    return decode_event(sig, topics, data, contract_address)


def _decode_with_abi(
    abi_path: str,
    topics: List[str],
    data_hex: str,
    contract_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Decode using a provided ABI file."""
    with open(abi_path) as f:
        abi = json.load(f)

    topic0 = topics[0].lower()

    for item in abi:
        if item.get("type") != "event":
            continue
        inputs = item.get("inputs", [])
        parts = [inp["type"] for inp in inputs]
        sig_str = f"{item['name']}({','.join(parts)})"
        computed_t0 = "0x" + keccak(text=sig_str).hex()

        if computed_t0.lower() == topic0:
            # Build indexed-aware signature from ABI
            sig_parts = []
            for inp in inputs:
                p = inp["type"]
                if inp.get("indexed"):
                    p += " indexed"
                if inp.get("name"):
                    p += " " + inp["name"]
                sig_parts.append(p)
            full_sig = f"{item['name']}({', '.join(sig_parts)})"
            return decode_event(full_sig, topics, data_hex, contract_address)

    return {
        "event_name": "Unknown",
        "contract_address": contract_address,
        "params": [],
        "signature": None,
        "topic0": topic0,
        "error": "No matching event in ABI",
    }


def decode_log_from_receipt(log_entry: Dict[str, Any]) -> Dict[str, Any]:
    """Decode a single log from a transaction receipt dict.

    log_entry should have: address, topics (list), data (hex string)
    """
    topics = log_entry.get("topics", [])
    data = log_entry.get("data", "0x")
    address = log_entry.get("address", None)

    if isinstance(topics, list) and len(topics) > 0:
        topic0 = topics[0] if isinstance(topics[0], str) else "0x" + topics[0].hex()
    else:
        return {"error": "No topics in log", "event_name": "Unknown", "params": []}

    topic1 = topics[1] if len(topics) > 1 else None
    topic2 = topics[2] if len(topics) > 2 else None
    topic3 = topics[3] if len(topics) > 3 else None

    if isinstance(data, bytes):
        data = "0x" + data.hex()

    return decode_log(topic0, topic1, topic2, topic3, data, address)


def decode_tx_receipt(w3_or_rpc: Union[str, Any], tx_hash: str, abi_file: Optional[str] = None) -> List[Dict[str, Any]]:
    """Fetch receipt from RPC and decode all logs."""
    if isinstance(w3_or_rpc, str):
        w3 = Web3(Web3.HTTPProvider(w3_or_rpc))
    else:
        w3 = w3_or_rpc

    receipt = w3.eth.get_transaction_receipt(tx_hash)
    results = []

    for log in receipt.get("logs", []):
        log_dict = {
            "address": log.get("address", ""),
            "topics": [t if isinstance(t, str) else "0x" + t.hex() for t in log.get("topics", [])],
            "data": log.get("data", "0x") if isinstance(log.get("data"), str) else "0x" + log.get("data", b"").hex(),
        }
        if abi_file:
            decoded = _decode_with_abi(abi_file, log_dict["topics"], log_dict["data"], log_dict["address"])
        else:
            decoded = decode_log_from_receipt(log_dict)
        results.append(decoded)

    return results


def batch_decode(logs: List[Dict[str, Any]], abi_file: Optional[str] = None) -> List[Dict[str, Any]]:
    """Decode a batch of log entries.

    Each log dict should have at minimum: topic0. Optional: topic1-3, data, address.
    """
    results = []
    for log in logs:
        if "topics" in log:
            topics = log["topics"]
            t0 = topics[0] if len(topics) > 0 else ""
            t1 = topics[1] if len(topics) > 1 else None
            t2 = topics[2] if len(topics) > 2 else None
            t3 = topics[3] if len(topics) > 3 else None
        else:
            t0 = log.get("topic0", "")
            t1 = log.get("topic1")
            t2 = log.get("topic2")
            t3 = log.get("topic3")

        data = log.get("data", "0x")
        addr = log.get("address")
        results.append(decode_log(t0, t1, t2, t3, data, addr, abi_file))
    return results

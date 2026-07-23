"""Core EVM event log decoder engine."""

from typing import Any


# Common Solidity type sizes (bytes)
TYPE_SIZES = {
    "uint8": 1, "uint16": 2, "uint32": 4, "uint64": 8,
    "uint128": 16, "uint256": 32, "int8": 1, "int16": 2,
    "int32": 4, "int64": 8, "int128": 16, "int256": 32,
    "bool": 1, "address": 20,
}


def decode_topic(topic: str, param_type: str) -> Any:
    """Decode an indexed parameter from a topic (32 bytes)."""
    topic = topic.lower().replace("0x", "")
    padded = topic.zfill(64)

    if param_type == "address":
        return "0x" + padded[24:64]
    elif param_type.startswith("uint"):
        return int(padded, 16)
    elif param_type.startswith("int"):
        val = int(padded, 16)
        if val >= 2**255:
            val -= 2**256
        return val
    elif param_type == "bool":
        return int(padded, 16) != 0
    elif param_type.startswith("bytes"):
        if param_type == "bytes":
            # indexed bytes/string -> keccak256 hash
            return {"_keccak256": "0x" + padded}
        size = int(param_type[5:])
        return "0x" + padded[: size * 2]
    elif param_type == "bytes32":
        return "0x" + padded
    elif param_type == "string":
        # indexed string -> keccak256 hash
        return {"_keccak256": "0x" + padded}
    else:
        return "0x" + padded


def decode_data(data: str, params: list[dict]) -> list[Any]:
    """Decode non-indexed parameters from the data field using ABI decoding."""
    if data.startswith("0x"):
        data = data[2:]
    if not data:
        return []

    results = []
    offset = 0

    # Separate static and dynamic params
    dynamic_params = []
    static_results = []

    for i, param in enumerate(params):
        ptype = param["type"]

        if ptype in ("string", "bytes") or ptype.endswith("[]"):
            dynamic_params.append((i, ptype))
            static_results.append(None)  # placeholder
        else:
            chunk = data[offset : offset + 64]
            if len(chunk) < 64:
                chunk = chunk.ljust(64, "0")
            static_results.append(decode_static(chunk, ptype))
            offset += 64

    # Now resolve dynamic types
    for idx, ptype in dynamic_params:
        # Read offset pointer
        ptr_chunk = data[idx * 64 : idx * 64 + 64]
        if len(ptr_chunk) < 64:
            ptr_chunk = ptr_chunk.ljust(64, "0")
        ptr = int(ptr_chunk, 16) * 2  # offset in hex chars

        if ptype == "string":
            length = int(data[ptr : ptr + 64], 16)
            str_data = data[ptr + 64 : ptr + 64 + length * 2]
            try:
                static_results[idx] = bytes.fromhex(str_data).decode("utf-8")
            except Exception:
                static_results[idx] = "0x" + str_data
        elif ptype == "bytes":
            length = int(data[ptr : ptr + 64], 16)
            static_results[idx] = "0x" + data[ptr + 64 : ptr + 64 + length * 2]
        else:
            static_results[idx] = f"(dynamic:{ptype})"

    return static_results


def decode_static(chunk: str, ptype: str) -> Any:
    """Decode a single static type from a 32-byte hex chunk."""
    chunk = chunk.zfill(64)

    if ptype == "address":
        return "0x" + chunk[24:64]
    elif ptype.startswith("uint"):
        return int(chunk, 16)
    elif ptype.startswith("int"):
        val = int(chunk, 16)
        if val >= 2**255:
            val -= 2**256
        return val
    elif ptype == "bool":
        return int(chunk, 16) != 0
    elif ptype.startswith("bytes") and ptype != "bytes":
        size = int(ptype[5:])
        return "0x" + chunk[: size * 2]
    elif ptype == "bytes32":
        return "0x" + chunk
    else:
        return "0x" + chunk


def decode_log(log: dict, known_events: dict) -> dict:
    """Decode a single log entry."""
    topics = log.get("topics", [])
    data = log.get("data", "0x")
    address = log.get("address", "")

    result = {
        "address": address,
        "raw_topics": topics,
        "raw_data": data,
        "event": "Unknown",
        "category": "unknown",
        "params": [],
        "indexed_values": [],
        "nonindexed_values": [],
        "sig_hash": topics[0] if topics else None,
    }

    if not topics:
        return result

    sig_hash = topics[0].lower()
    known = known_events.get(sig_hash)

    if known:
        result["event"] = known["name"]
        result["category"] = known.get("category", "unknown")
        params = known["params"]

        indexed_params = [p for p in params if p.get("indexed")]
        nonindexed_params = [p for p in params if not p.get("indexed")]

        # Decode indexed (topics[1:])
        for i, param in enumerate(indexed_params):
            if i + 1 < len(topics):
                val = decode_topic(topics[i + 1], param["type"])
                result["indexed_values"].append({
                    "name": param["name"],
                    "type": param["type"],
                    "value": val,
                    "is_hash": isinstance(val, dict) and "_keccak256" in val,
                })
            else:
                result["indexed_values"].append({
                    "name": param["name"],
                    "type": param["type"],
                    "value": None,
                })

        # Decode non-indexed (data field)
        decoded_data = decode_data(data, nonindexed_params)
        for i, val in enumerate(decoded_data):
            if i < len(nonindexed_params):
                result["nonindexed_values"].append({
                    "name": nonindexed_params[i]["name"],
                    "type": nonindexed_params[i]["type"],
                    "value": val,
                })

        # Merge for convenience
        result["params"] = [
            {"name": v["name"], "type": v["type"], "value": v["value"],
             "indexed": True, "is_hash": v.get("is_hash", False)}
            for v in result["indexed_values"]
        ] + [
            {"name": v["name"], "type": v["type"], "value": v["value"],
             "indexed": False, "is_hash": False}
            for v in result["nonindexed_values"]
        ]
    else:
        # Unknown event — try generic decode
        result["event"] = f"Unknown({sig_hash[:10]}...)"
        result["category"] = "unknown"
        result["params"] = generic_decode_topics(topics, data)

    return result


def generic_decode_topics(topics: list[str], data: str) -> list[dict]:
    """Attempt generic decoding for unknown events."""
    params = []
    # Topics after sig are likely indexed params
    for i, t in enumerate(topics[1:], 1):
        t_clean = t.lower().replace("0x", "").zfill(64)
        # Heuristic: if upper 12 bytes are zero, likely address
        if t_clean[:24] == "0" * 24 and t_clean[24:] != "0" * 40:
            params.append({
                "name": f"indexed_{i}", "type": "address",
                "value": "0x" + t_clean[24:], "indexed": True, "is_hash": False
            })
        else:
            params.append({
                "name": f"indexed_{i}", "type": "uint256",
                "value": int(t_clean, 16), "indexed": True, "is_hash": False
            })

    # Try to decode data as uint256 chunks
    if data and data != "0x":
        clean = data[2:] if data.startswith("0x") else data
        chunks = [clean[i:i+64] for i in range(0, len(clean), 64)]
        for j, chunk in enumerate(chunks):
            chunk = chunk.ljust(64, "0")
            # Heuristic address detection
            if chunk[:24] == "0" * 24 and chunk[24:] != "0" * 40:
                params.append({
                    "name": f"data_{j}", "type": "address",
                    "value": "0x" + chunk[24:], "indexed": False, "is_hash": False
                })
            else:
                params.append({
                    "name": f"data_{j}", "type": "uint256",
                    "value": int(chunk, 16), "indexed": False, "is_hash": False
                })

    return params

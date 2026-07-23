"""Tests for EVM Event Decoder."""

import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from decoder import decode_log, decode_topic, decode_data, decode_static, generic_decode_topics
from events import load_known_events, search_events, get_categories


def test_decode_transfer():
    """Test decoding ERC-20 Transfer event."""
    known = load_known_events()
    log = {
        "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        "topics": [
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            "0x00000000000000000000000028C6c06298d514Db089934071355E5743bf21d60",
            "0x00000000000000000000000021a31ee1afc51d94c2efccaa2092ad1028285549",
        ],
        "data": "0x000000000000000000000000000000000000000000000000000000003b9aca00",
    }

    result = decode_log(log, known)
    assert result["event"] == "Transfer", f"Expected Transfer, got {result['event']}"
    assert result["category"] == "token", f"Expected token, got {result['category']}"
    assert len(result["params"]) == 3

    # Check from address
    assert result["params"][0]["name"] == "from"
    assert result["params"][0]["value"].lower() == "0x28c6c06298d514db089934071355e5743bf21d60"

    # Check to address
    assert result["params"][1]["name"] == "to"
    assert result["params"][1]["value"].lower() == "0x21a31ee1afc51d94c2efccaa2092ad1028285549"

    # Check value (1000000000 = 10 USDC with 8 decimals, or 1 gwei)
    assert result["params"][2]["name"] == "value"
    assert result["params"][2]["value"] == 1000000000

    print("  [PASS] test_decode_transfer")


def test_decode_approval():
    """Test decoding ERC-20 Approval event."""
    known = load_known_events()
    log = {
        "address": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
        "topics": [
            "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
            "0x000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "0x0000000000000000000000001111111254eeb25477b68fb85ed929f73a960582",
        ],
        "data": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    }

    result = decode_log(log, known)
    assert result["event"] == "Approval"
    assert result["category"] == "token"
    assert result["params"][2]["value"] == 2**256 - 1  # max uint256

    print("  [PASS] test_decode_approval")


def test_decode_unknown():
    """Test decoding unknown event falls back to generic decode."""
    known = load_known_events()
    log = {
        "address": "0x1234567890abcdef1234567890abcdef12345678",
        "topics": [
            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "0x000000000000000000000000abcdefabcdefabcdefabcdefabcdefabcdefabcd",
        ],
        "data": "0x0000000000000000000000000000000000000000000000000000000000000064",
    }

    result = decode_log(log, known)
    assert result["event"].startswith("Unknown(")
    assert result["category"] == "unknown"
    assert len(result["params"]) >= 1  # at least the indexed param

    print("  [PASS] test_decode_unknown")


def test_decode_topic_address():
    """Test topic decoding for address type."""
    topic = "0x00000000000000000000000028C6c06298d514Db089934071355E5743bf21d60"
    val = decode_topic(topic, "address")
    assert val.lower() == "0x28c6c06298d514db089934071355e5743bf21d60"

    print("  [PASS] test_decode_topic_address")


def test_decode_topic_uint256():
    """Test topic decoding for uint256 type."""
    topic = "0x00000000000000000000000000000000000000000000000000000000000000ff"
    val = decode_topic(topic, "uint256")
    assert val == 255

    print("  [PASS] test_decode_topic_uint256")


def test_decode_static_uint256():
    """Test static ABI decoding for uint256."""
    chunk = "0000000000000000000000000000000000000000000000000de0b6b3a7640000"
    val = decode_static(chunk, "uint256")
    assert val == 10**18  # 1 ETH in wei

    print("  [PASS] test_decode_static_uint256")


def test_search_events():
    """Test event search by name."""
    known = load_known_events()
    results = search_events("transfer", known)
    assert len(results) >= 1
    names = [r["name"] for r in results]
    assert "Transfer" in names

    print("  [PASS] test_search_events")


def test_get_categories():
    """Test category statistics."""
    known = load_known_events()
    cats = get_categories(known)
    assert "token" in cats
    assert "defi" in cats
    assert cats["token"] >= 1

    print("  [PASS] test_get_categories")


def test_sample_logs_file():
    """Test decoding from sample JSON file."""
    known = load_known_events()
    sample_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "examples", "sample_logs.json"
    )

    if not os.path.exists(sample_path):
        print("  [SKIP] test_sample_logs_file — sample file not found")
        return

    with open(sample_path) as f:
        logs = json.load(f)

    for log in logs:
        result = decode_log(log, known)
        assert "event" in result
        assert "params" in result

    print("  [PASS] test_sample_logs_file")


def main():
    print("\nRunning EVM Event Decoder tests...\n")

    tests = [
        test_decode_transfer,
        test_decode_approval,
        test_decode_unknown,
        test_decode_topic_address,
        test_decode_topic_uint256,
        test_decode_static_uint256,
        test_search_events,
        test_get_categories,
        test_sample_logs_file,
    ]

    passed = 0
    failed = 0

    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f"  [FAIL] {test.__name__}: {e}")
            failed += 1

    print(f"\nResults: {passed} passed, {failed} failed, {passed + failed} total\n")

    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()

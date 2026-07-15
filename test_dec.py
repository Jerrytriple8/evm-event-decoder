"""Tests for evm-event-decoder."""

import json
import pytest
from decoder_core import (
    compute_topic0,
    topic0_to_sig,
    parse_signature,
    decode_event,
    decode_log,
    decode_log_from_receipt,
    batch_decode,
    KNOWN_EVENTS,
    normalize_type,
)


class TestComputeTopic0:
    """Test keccak256 topic0 computation."""

    def test_transfer_topic0(self):
        sig = "Transfer(address,address,uint256)"
        result = compute_topic0(sig)
        expected = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        assert result == expected

    def test_approval_topic0(self):
        sig = "Approval(address,address,uint256)"
        result = compute_topic0(sig)
        expected = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
        assert result == expected

    def test_swap_topic0(self):
        sig = "Swap(address,uint256,uint256,uint256,uint256,address)"
        result = compute_topic0(sig)
        assert result == "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822"

    def test_transfer_with_indexed(self):
        """Indexed keywords should not affect topic0."""
        sig = "Transfer(address indexed from, address indexed to, uint256 value)"
        result = compute_topic0(sig)
        expected = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        assert result == expected


class TestParseSignature:
    """Test signature parsing."""

    def test_basic_parse(self):
        name, params = parse_signature("Transfer(address,address,uint256)")
        assert name == "Transfer"
        assert len(params) == 3
        assert params[0] == ("address", False)
        assert params[1] == ("address", False)
        assert params[2] == ("uint256", False)

    def test_indexed_parse(self):
        name, params = parse_signature(
            "Transfer(address indexed from, address indexed to, uint256 value)"
        )
        assert name == "Transfer"
        assert params[0] == ("address", True)
        assert params[1] == ("address", True)
        assert params[2] == ("uint256", False)

    def test_empty_params(self):
        name, params = parse_signature("Pause()")
        assert name == "Pause"
        assert params == []


class TestTopic0ToSig:
    """Test topic0 to signature lookup."""

    def test_known_transfer(self):
        sig = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        result = topic0_to_sig(sig, use_4byte=False)
        assert result is not None
        assert "Transfer" in result
        assert "address" in result

    def test_known_approval(self):
        sig = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
        result = topic0_to_sig(sig, use_4byte=False)
        assert result is not None
        assert "Approval" in result

    def test_unknown_returns_none_without_4byte(self):
        sig = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        result = topic0_to_sig(sig, use_4byte=False)
        assert result is None


class TestDecodeEvent:
    """Test full event decoding."""

    def test_decode_transfer_event(self):
        """Decode a real Transfer event with indexed signature."""
        sig = "Transfer(address indexed from, address indexed to, uint256 value)"
        from_addr_padded = "0x000000000000000000000000a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        to_addr_padded = "0x000000000000000000000000f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5"
        topics = [
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            from_addr_padded,
            to_addr_padded,
        ]
        # value = 1000 (0x3e8) encoded as uint256 = 32 bytes
        data = "0x" + "0" * 61 + "3e8"

        result = decode_event(sig, topics, data)
        assert result["event_name"] == "Transfer"
        assert len(result["params"]) == 3
        # param_2 is the non-indexed uint256 value
        assert result["params"][2]["value"] == 1000
        # indexed params should have address values
        assert result["params"][0]["indexed"] is True
        assert result["params"][1]["indexed"] is True
        assert result["params"][2]["indexed"] is False

    def test_decode_approval_event(self):
        sig = "Approval(address indexed owner, address indexed spender, uint256 value)"
        owner = "0x000000000000000000000000" + "a1" * 20
        spender = "0x000000000000000000000000" + "b2" * 20
        topics = [
            "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
            owner,
            spender,
        ]
        # max uint256
        data = "0x" + "f" * 64

        result = decode_event(sig, topics, data)
        assert result["event_name"] == "Approval"
        assert len(result["params"]) == 3
        assert result["params"][2]["value"] == 2**256 - 1


class TestDecodeLog:
    """Test decode_log function."""

    def test_decode_known_transfer(self):
        topic0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        topic1 = "0x000000000000000000000000" + "aa" * 20
        topic2 = "0x000000000000000000000000" + "bb" * 20
        data = "0x" + "0" * 62 + "2a"  # 42

        result = decode_log(topic0, topic1, topic2, data=data)
        assert result["event_name"] == "Transfer"
        assert result["params"][2]["value"] == 42

    def test_unknown_topic0(self):
        topic0 = "0x" + "ab" * 32
        result = decode_log(topic0, use_4byte=False)
        assert result["event_name"] == "Unknown"
        assert result.get("error") is not None

    def test_decode_log_from_receipt_dict(self):
        log_entry = {
            "address": "0x" + "cc" * 20,
            "topics": [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x000000000000000000000000" + "11" * 20,
                "0x000000000000000000000000" + "22" * 20,
            ],
            "data": "0x" + "0" * 60 + "ffff",
        }
        result = decode_log_from_receipt(log_entry)
        assert result["event_name"] == "Transfer"
        assert result["params"][2]["value"] == 65535


class TestBatchDecode:
    """Test batch decoding."""

    def test_batch_multiple_logs(self):
        logs = [
            {
                "topic0": "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "topic1": "0x000000000000000000000000" + "aa" * 20,
                "topic2": "0x000000000000000000000000" + "bb" * 20,
                "data": "0x" + "0" * 63 + "1",
            },
            {
                "topic0": "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",
                "topic1": "0x000000000000000000000000" + "cc" * 20,
                "topic2": "0x000000000000000000000000" + "dd" * 20,
                "data": "0x" + "f" * 64,
            },
        ]
        results = batch_decode(logs)
        assert len(results) == 2
        assert results[0]["event_name"] == "Transfer"
        assert results[1]["event_name"] == "Approval"
        assert results[0]["params"][2]["value"] == 1
        assert results[1]["params"][2]["value"] == 2**256 - 1


class TestNormalizeType:
    def test_uint_alias(self):
        assert normalize_type("uint") == "uint256"

    def test_int_alias(self):
        assert normalize_type("int") == "int256"

    def test_address_unchanged(self):
        assert normalize_type("address") == "address"

    def test_uint256_unchanged(self):
        assert normalize_type("uint256") == "uint256"


class TestKnownEventsDict:
    def test_contains_transfer(self):
        t0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        assert t0 in KNOWN_EVENTS
        assert KNOWN_EVENTS[t0] == "Transfer(address,address,uint256)"

    def test_contains_deposit(self):
        t0 = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"
        assert t0 in KNOWN_EVENTS
        assert "Deposit" in KNOWN_EVENTS[t0]

    def test_contains_withdrawal(self):
        t0 = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"
        assert t0 in KNOWN_EVENTS
        assert "Withdrawal" in KNOWN_EVENTS[t0]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

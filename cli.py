#!/usr/bin/env python3
"""EVM Event Log Decoder — CLI entry point.

Decodes raw EVM event logs from transaction hashes, raw hex data, or JSON files.
Matches against 400+ known event signatures from major DeFi protocols.
"""

import argparse
import json
import sys

from decoder import decode_log
from events import load_known_events, search_events, get_categories
from fetcher import EVMFetcher, query_4byte
from reporter import print_decoded_logs, print_json, print_search_results, print_category_stats


DEFAULT_RPC = "https://eth.llamarpc.com"


def parse_args():
    parser = argparse.ArgumentParser(
        prog="evm-event-decoder",
        description="Decode raw EVM event logs from tx hashes or hex data.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --tx 0xabc...def --rpc https://eth.llamarpc.com
  %(prog)s --raw 0xddf252ad...  --topics 0xddf252ad... 0x000...from 0x000...to
  %(prog)s --file logs.json
  %(prog)s --search swap
  %(prog)s --categories
        """,
    )

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tx", help="Transaction hash — fetch and decode its logs")
    mode.add_argument("--file", help="JSON file containing array of log objects")
    mode.add_argument("--raw", nargs=argparse.REMAINDER,
                       help="Raw log: --raw <data> --topics <t0> <t1> ... <address 0x...>")
    mode.add_argument("--search", help="Search known event signatures by name")
    mode.add_argument("--categories", action="store_true", help="Show known event category stats")

    parser.add_argument("--rpc", default=DEFAULT_RPC,
                        help=f"RPC endpoint URL (default: {DEFAULT_RPC})")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="Output as JSON")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show raw topics/data alongside decoded")
    parser.add_argument("--category", help="Filter by event category (defi, token, nft, etc.)")
    parser.add_argument("--4byte", action="store_true", dest="use_4byte",
                        help="Query 4bytes.directory for unknown events (network required)")

    return parser.parse_args()


def decode_from_tx(tx_hash: str, rpc_url: str, known_events: dict, use_4byte: bool) -> list[dict]:
    """Fetch tx receipt and decode all logs."""
    fetcher = EVMFetcher(rpc_url)
    receipt = fetcher.get_transaction_receipt(tx_hash)

    logs = receipt.get("logs", [])
    if not logs:
        print(f"No logs in transaction {tx_hash}", file=sys.stderr)
        return []

    decoded = []
    for log in logs:
        result = decode_log(log, known_events)

        # Try 4byte for unknown events
        if use_4byte and result["category"] == "unknown" and result.get("sig_hash"):
            matches = query_4byte(result["sig_hash"])
            if matches:
                result["event"] = matches[0]
                result["_4byte_matches"] = matches

        decoded.append(result)

    return decoded


def decode_from_file(file_path: str, known_events: dict, use_4byte: bool) -> list[dict]:
    """Decode logs from a JSON file."""
    with open(file_path) as f:
        data = json.load(f)

    if isinstance(data, dict) and "logs" in data:
        logs = data["logs"]
    elif isinstance(data, list):
        logs = data
    else:
        raise ValueError("JSON must be array of log objects or {logs: [...]}")

    decoded = []
    for log in logs:
        result = decode_log(log, known_events)
        if use_4byte and result["category"] == "unknown" and result.get("sig_hash"):
            matches = query_4byte(result["sig_hash"])
            if matches:
                result["event"] = matches[0]
        decoded.append(result)

    return decoded


def decode_raw_log(args_raw: list[str], known_events: dict) -> list[dict]:
    """Decode a single raw log from --raw args.

    Expected format: --raw <data> --topics <t0> <t1> ... [address <addr>]
    Simplified: --raw <data> <topic0> [topic1] [topic2] [topic3] [address]
    """
    if not args_raw:
        print("Error: --raw requires at least data hex", file=sys.stderr)
        sys.exit(1)

    # Parse arguments
    data = None
    topics = []
    address = ""

    i = 0
    while i < len(args_raw):
        arg = args_raw[i]

        if arg == "--topics":
            # Next args are topics until we hit another flag or end
            i += 1
            while i < len(args_raw) and not args_raw[i].startswith("--"):
                if args_raw[i].startswith("0x"):
                    topics.append(args_raw[i])
                i += 1
            continue
        elif arg == "--address" or arg == "--addr":
            i += 1
            if i < len(args_raw):
                address = args_raw[i]
            i += 1
            continue
        elif data is None and arg.startswith("0x"):
            data = arg
        elif arg.startswith("0x") and not data:
            data = arg
        elif arg.startswith("0x"):
            topics.append(arg)

        i += 1

    if not data:
        data = "0x"

    log = {
        "address": address,
        "topics": topics,
        "data": data,
    }

    return [decode_log(log, known_events)]


def main():
    args = parse_args()
    known_events = load_known_events()

    # Category stats mode
    if args.categories:
        print_category_stats(known_events)
        return

    # Search mode
    if args.search:
        results = search_events(args.search, known_events)
        if args.json_output:
            print(json.dumps(results, indent=2))
        else:
            print_search_results(results)
        return

    # Decode modes
    decoded = []

    if args.tx:
        decoded = decode_from_tx(args.tx, args.rpc, known_events, args.use_4byte)
    elif args.file:
        decoded = decode_from_file(args.file, known_events, args.use_4byte)
    elif args.raw is not None:
        decoded = decode_raw_log(args.raw, known_events)

    # Apply category filter
    if args.category and decoded:
        cat_lower = args.category.lower()
        decoded = [d for d in decoded if d.get("category", "").lower() == cat_lower]

    # Output
    if args.json_output:
        print_json(decoded)
    else:
        print_decoded_logs(decoded, verbose=args.verbose)

    # Exit code: 0 = success, 1 = had unknown events
    unknown_count = sum(1 for d in decoded if d.get("category") == "unknown")
    if unknown_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()

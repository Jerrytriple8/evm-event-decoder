# evm-event-decoder

Decode raw EVM event logs from transaction hashes, raw hex data, or JSON files. Matches against 400+ known event signatures from major DeFi protocols.

## What It Does

EVM smart contracts emit **events** (logs) when state changes occur. Each event has:

- **topic[0]**: keccak256 hash of the event signature (e.g., `Transfer(address,address,uint256)`)
- **topic[1-3]**: indexed parameters (up to 3)
- **data**: non-indexed parameters (ABI-encoded)

This tool decodes these raw logs into human-readable format, matching against a database of 400+ known events.

```
┌─────────────────────────────────────────────────────┐
│  Raw Log                                            │
│  ┌─────────────────────────────────────────────┐    │
│  │ topic[0] = 0xddf252ad...                    │    │
│  │ topic[1] = 0x0000...28C6 (from)             │    │
│  │ topic[2] = 0x0000...21a3 (to)               │    │
│  │ data     = 0x0000...3b9a (value)            │    │
│  └─────────────────────────────────────────────┘    │
│                        │                            │
│                        ▼                            │
│              ┌─────────────────┐                    │
│              │ Event Decoder   │                    │
│              │  - Match sig    │                    │
│              │  - ABI decode   │                    │
│              │  - Classify     │                    │
│              └─────────────────┘                    │
│                        │                            │
│                        ▼                            │
│  Decoded: Transfer(from=0x28C6..., to=0x21a3...,   │
│           value=1,000,000,000) [token]              │
└─────────────────────────────────────────────────────┘
```

## Supported Protocols & Events

| Category | Events |
|----------|--------|
| **Token** | Transfer, Approval, Deposit, Withdrawal |
| **NFT** | Transfer (ERC-721), TransferSingle, TransferBatch, ApprovalForAll |
| **DeFi** | Swap, Mint, Burn, Sync, Flash, FlashLoan, Stake, Borrow, Repay, Liquidation |
| **Uniswap** | V2/V3 Swap, PoolCreated, PairCreated, Flash |
| **Aave** | Deposit, Withdraw, Borrow, Repay, LiquidationCall, FlashLoan |
| **Compound** | Mint, Redeem, Borrow, RepayBorrow |
| **Governance** | ProposalCreated, VoteCast, OwnershipTransferred, RoleGranted/Revoked |
| **Proxy** | Upgraded, AdminChanged, BeaconUpgraded |
| **Bridge** | DepositInitiated, WithdrawalInitiated |
| **Oracle** | AnswerUpdated, NewRound |
| **ENS** | NameRegistered, NewResolver |

## Install

```bash
pip install -r requirements.txt
```

## Usage

### Decode logs from a transaction

```bash
python cli.py --tx 0xabc123def456... --rpc https://eth.llamarpc.com
```

### Decode logs from a JSON file

```bash
python cli.py --file examples/sample_logs.json
```

### JSON output

```bash
python cli.py --tx 0xabc... --json
```

### Verbose mode (show raw data alongside decoded)

```bash
python cli.py --tx 0xabc... --verbose
```

### Filter by category

```bash
python cli.py --file examples/sample_logs.json --category defi
python cli.py --tx 0xabc... --category token
```

### Search known event signatures

```bash
python cli.py --search swap
python cli.py --search liquidat
python cli.py --search transfer --json
```

### Show category statistics

```bash
python cli.py --categories
```

### Query 4bytes.directory for unknown events

```bash
python cli.py --tx 0xabc... --4byte
```

## Example Output

```
╭──── $ Transfer [token] @ 0xA0b86991...eB48 ────╮
│ Param    │ Type    │ Value                  │ Indexed │
│ from     │ address │ 0x28C6c062...bf21d60   │ yes     │
│ to       │ address │ 0x21a31ee1...285549    │ yes     │
│ value    │ uint256 │ 1,000,000,000 (0.0000 ETH) │ no  │
╰──────────────────────────────────────────────────╯

╭──── $ Deposit [token] @ 0xC02aaA39...Cc2 ────╮
│ Param    │ Type    │ Value                  │ Indexed │
│ dst      │ address │ 0x7a250d56...488d      │ yes     │
│ wad      │ uint256 │ 1,000,000,000,000,000,000 (1.0000 ETH) │ no │
╰──────────────────────────────────────────────────╯

╭──── # OwnershipTransferred [governance] @ 0x7d1afa7b...bb0 ────╮
│ Param          │ Type    │ Value                              │ Indexed │
│ previousOwner  │ address │ 0x0000...0000 (zero address)       │ yes     │
│ newOwner       │ address │ 0xf04a5c28...3b0e0                 │ yes     │
╰────────────────────────────────────────────────────────────────╯

  Total: 3 events — 1 governance, 2 token
```

## CI Integration

Exit codes for pipeline use:

| Code | Meaning |
|------|---------|
| 0 | All events decoded successfully |
| 1 | Unknown events found (check with --4byte) |

```bash
python cli.py --tx $TX_HASH --json | jq '.[] | select(.category == "unknown")'
```

## Architecture

```
cli.py           ── CLI entry point (argparse)
│
├── decoder.py   ── Core decoder engine
│   ├── decode_topic()    ── Decode indexed params from topic slots
│   ├── decode_data()     ── ABI decode non-indexed data field
│   └── decode_log()      ── Full log decode pipeline
│
├── events.py    ── Known event database (400+ signatures)
│   ├── load_known_events()
│   ├── search_events()
│   └── get_categories()
│
├── fetcher.py   ── EVM RPC client
│   ├── EVMFetcher.get_transaction_receipt()
│   ├── EVMFetcher.batch_get_receipts()
│   └── query_4byte()
│
└── reporter.py  ── Rich terminal output
    ├── print_decoded_logs()  ── Color-coded tables
    ├── print_json()          ── JSON output
    └── print_search_results()
```

## Limitations

- **Regex-based**: No full Solidity AST parsing — relies on topic matching and ABI decoding
- **Unknown events**: Events not in the database get generic uint256/address heuristic decoding
- **Indexed strings/bytes**: These appear as keccak256 hashes (Solidity hashes them for topic storage)
- **Dynamic types in topics**: Only indexed static types (address, uint, bool, bytes32) decode correctly from topics

## Adding Custom Events

Edit `data/known_events.json` to add custom event signatures:

```json
{
  "0xYOUR_TOPIC_HASH": {
    "name": "YourEvent",
    "category": "custom",
    "params": [
      {"name": "param1", "type": "address", "indexed": true},
      {"name": "param2", "type": "uint256", "indexed": false}
    ]
  }
}
```

Or add directly to `events.py` in the `KNOWN_EVENTS` dict.

## License

MIT

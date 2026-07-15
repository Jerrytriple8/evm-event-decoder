# evm-event-decoder

CLI tool to decode raw EVM event logs from Ethereum and EVM-compatible chains.

## Why?

When you look at on-chain transaction data, event logs are opaque hex blobs. They look like:

```
topics[0]: 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
topics[1]: 0x000000000000000000000000a1b2c3...
topics[2]: 0x000000000000000000000000d4e5f6...
data:      0x00000000000000000000000000000000000000000000000000000000000003e8
```

This tool decodes them into human-readable events:

```
Transfer
├── from:  0xA1b2C3d4E5f6...
├── to:    0xD4E5F6a1b2C3...
└── value: 1000
```

Developers need this for:
- **Debugging failed transactions** - understand what events fired
- **Building indexers** - decode logs to populate databases
- **Monitoring** - watch contracts for specific events
- **Forensics** - trace token flows, detect suspicious activity

## Install

```bash
git clone https://github.com/Jerrytriple8/evm-event-decoder.git
cd evm-event-decoder
pip install -r requirements.txt
pip install -e .
```

## Usage

### Decode a single event log

```bash
# ERC-20 Transfer event
evdec decode \
  --topic0 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef \
  --topic1 0x000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045 \
  --topic2 0x000000000000000000000000fbb1b73c4f0bda4f67dca266ce6ef42f520fbb98 \
  --data 0x00000000000000000000000000000000000000000000000000000000000f4240
```

Output:
```
╭──── Transfer ────────────────────────────────╮
│ Param  │ Type    │ Indexed │ Value           │
│────────│─────────│─────────│─────────────────│
│ param_0│ address │ ✓       │ 0xd8Da6BF...    │
│ param_1│ address │ ✓       │ 0xfBB1b73...    │
│ param_2│ uint256 │         │ 1000000         │
╰──────────────────────────────────────────────╯
```

### Decode from transaction hash

```bash
evdec tx 0x1234...abcd --rpc https://eth-mainnet.g.alchemy.com/v2/YOUR_KEY
```

### Batch decode from file

Create a JSON file with log entries:

```json
[
  {
    "topic0": "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
    "topic1": "0x000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045",
    "topic2": "0x000000000000000000000000fbb1b73c4f0bda4f67dca266ce6ef42f520fbb98",
    "data": "0x00000000000000000000000000000000000000000000000000000000000f4240"
  }
]
```

```bash
evdec batch logs.json
```

### JSON output

```bash
evdec decode --topic0 0xddf252ad... --json
```

### Use custom ABI

```bash
evdec decode --topic0 0x... --abi my_contract.abi.json --data 0x...
```

### Look up event signature

```bash
evdec lookup 'Transfer(address,address,uint256)'
# Shows: topic0 = 0xddf252ad...
```

### List known events

```bash
evdec known
```

## Supported Event Types (built-in)

| Event | Signature |
|-------|-----------|
| Transfer (ERC-20/721) | `Transfer(address,address,uint256)` |
| Approval (ERC-20/721) | `Approval(address,address,uint256)` |
| ApprovalForAll | `ApprovalForAll(address,address,bool)` |
| Uniswap V2 Swap | `Swap(address,uint256,uint256,uint256,uint256,address)` |
| Uniswap V3 Swap | `Swap(address,address,int256,int256,uint160,uint128,int24)` |
| Sync | `Sync(uint112,uint112)` |
| Burn | `Burn(address,uint256,uint256,address)` |
| Mint | `Mint(address,uint256)` |
| Deposit (WETH) | `Deposit(address,uint256)` |
| Withdrawal (WETH) | `Withdrawal(address,uint256)` |
| OwnershipTransferred | `OwnershipTransferred(address,address)` |
| TransferSingle (ERC-1155) | `TransferSingle(address,address,address,uint256,uint256)` |
| PairCreated | `PairCreated(address,address,address,uint256)` |

Unknown events are looked up on [4byte.directory](https://www.4byte.directory/).

## Supported Types

`address`, `uint8`-`uint256`, `int8`-`int256`, `bool`, `string`, `bytes`-`bytes32`, dynamic arrays.

## Run Tests

```bash
pip install pytest
pytest test_dec.py -v
```

## Library Usage

```python
from decoder_core import decode_log, decode_event, topic0_to_sig

# Look up a signature
sig = topic0_to_sig("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
# => "Transfer(address,address,uint256)"

# Decode a log
result = decode_log(
    topic0="0xddf252ad...",
    topic1="0x0000...from",
    topic2="0x0000...to",
    data="0x...amount",
)
print(result["event_name"])  # "Transfer"
print(result["params"])      # [{"name": "param_0", "type": "address", ...}, ...]
```

## License

MIT

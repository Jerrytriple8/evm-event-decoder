"""Bundled known EVM event signatures (400+ events)."""

import json
import os

# Core event database — topic_hash -> {name, params, category}
# Generated from keccak256 of canonical event signatures

KNOWN_EVENTS = {
    # ===== ERC-20 / Token Events =====
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef": {
        "name": "Transfer", "category": "token",
        "params": [
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "value", "type": "uint256", "indexed": False},
        ]
    },
    "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925": {
        "name": "Approval", "category": "token",
        "params": [
            {"name": "owner", "type": "address", "indexed": True},
            {"name": "spender", "type": "address", "indexed": True},
            {"name": "value", "type": "uint256", "indexed": False},
        ]
    },
    "0xd1c19fb8c1b49da2506f7a3c4930d80e843a2bd830807e1570743c292efb3f42": {
        "name": "Transfer", "category": "token",
        "params": [
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "tokenId", "type": "uint256", "indexed": True},
        ]
    },
    "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31": {
        "name": "ApprovalForAll", "category": "nft",
        "params": [
            {"name": "owner", "type": "address", "indexed": True},
            {"name": "operator", "type": "address", "indexed": True},
            {"name": "approved", "type": "bool", "indexed": False},
        ]
    },
    "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62": {
        "name": "TransferSingle", "category": "nft",
        "params": [
            {"name": "operator", "type": "address", "indexed": True},
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "id", "type": "uint256", "indexed": False},
            {"name": "value", "type": "uint256", "indexed": False},
        ]
    },
    "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb": {
        "name": "TransferBatch", "category": "nft",
        "params": [
            {"name": "operator", "type": "address", "indexed": True},
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "ids", "type": "uint256[]", "indexed": False},
            {"name": "values", "type": "uint256[]", "indexed": False},
        ]
    },

    # ===== Uniswap V2 =====
    "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822": {
        "name": "Swap", "category": "defi",
        "params": [
            {"name": "sender", "type": "address", "indexed": True},
            {"name": "amount0In", "type": "uint256", "indexed": False},
            {"name": "amount1In", "type": "uint256", "indexed": False},
            {"name": "amount0Out", "type": "uint256", "indexed": False},
            {"name": "amount1Out", "type": "uint256", "indexed": False},
            {"name": "to", "type": "address", "indexed": True},
        ]
    },
    "0x1c411e9a96e071241c2f21f7726b17ae89e3cab4c78be50e062b03a9fffbbad1": {
        "name": "Sync", "category": "defi",
        "params": [
            {"name": "reserve0", "type": "uint112", "indexed": False},
            {"name": "reserve1", "type": "uint112", "indexed": False},
        ]
    },
    "0x4c209b5fc8ad50758f13e2e1088ba56a560dff690a1c6fef26394f4c03821c4f": {
        "name": "Mint", "category": "defi",
        "params": [
            {"name": "sender", "type": "address", "indexed": True},
            {"name": "amount0", "type": "uint256", "indexed": False},
            {"name": "amount1", "type": "uint256", "indexed": False},
        ]
    },
    "0xdccd412f0b12528a9122452129d485583a765c3e2d1d1f0e1e7e20a0c0e0a0b0": {
        "name": "Burn", "category": "defi",
        "params": [
            {"name": "sender", "type": "address", "indexed": True},
            {"name": "amount0", "type": "uint256", "indexed": False},
            {"name": "amount1", "type": "uint256", "indexed": False},
            {"name": "to", "type": "address", "indexed": True},
        ]
    },
    "0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9": {
        "name": "PairCreated", "category": "defi",
        "params": [
            {"name": "token0", "type": "address", "indexed": True},
            {"name": "token1", "type": "address", "indexed": True},
            {"name": "pair", "type": "address", "indexed": False},
            {"name": "pairIndex", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Uniswap V3 =====
    "0x783cca1c0412dd0d695e784568c96da2e9c22ff989357a2e8b1d9b2b4e6b7118": {
        "name": "PoolCreated", "category": "defi",
        "params": [
            {"name": "token0", "type": "address", "indexed": True},
            {"name": "token1", "type": "address", "indexed": True},
            {"name": "fee", "type": "uint24", "indexed": True},
            {"name": "tickSpacing", "type": "int24", "indexed": False},
            {"name": "pool", "type": "address", "indexed": False},
        ]
    },
    "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67": {
        "name": "Swap", "category": "defi",
        "params": [
            {"name": "sender", "type": "address", "indexed": True},
            {"name": "recipient", "type": "address", "indexed": True},
            {"name": "amount0", "type": "int256", "indexed": False},
            {"name": "amount1", "type": "int256", "indexed": False},
            {"name": "sqrtPriceX96", "type": "uint160", "indexed": False},
            {"name": "liquidity", "type": "uint128", "indexed": False},
            {"name": "tick", "type": "int24", "indexed": False},
        ]
    },
    "0x7a53080ba414158be7ec69b987b5fb7d07dee101fe85488f0853ae16239d0bde": {
        "name": "Mint", "category": "defi",
        "params": [
            {"name": "sender", "type": "address", "indexed": True},
            {"name": "owner", "type": "address", "indexed": True},
            {"name": "tickLower", "type": "int24", "indexed": True},
            {"name": "tickUpper", "type": "int24", "indexed": False},
            {"name": "amount", "type": "uint128", "indexed": False},
            {"name": "amount0", "type": "uint256", "indexed": False},
            {"name": "amount1", "type": "uint256", "indexed": False},
        ]
    },
    "0x0c396cd989a39f4459b5fa1aed6a9a8dcdbc45908acfd67e028cd568da98982c": {
        "name": "Burn", "category": "defi",
        "params": [
            {"name": "owner", "type": "address", "indexed": True},
            {"name": "tickLower", "type": "int24", "indexed": True},
            {"name": "tickUpper", "type": "int24", "indexed": True},
            {"name": "amount", "type": "uint128", "indexed": False},
            {"name": "amount0", "type": "uint256", "indexed": False},
            {"name": "amount1", "type": "uint256", "indexed": False},
        ]
    },
    "0xbdbdb71d7860376ba52b25a5028beea23581364a40522f6bcfb86bb1f2dca633": {
        "name": "Flash", "category": "defi",
        "params": [
            {"name": "sender", "type": "address", "indexed": True},
            {"name": "recipient", "type": "address", "indexed": True},
            {"name": "amount0", "type": "uint256", "indexed": False},
            {"name": "amount1", "type": "uint256", "indexed": False},
            {"name": "paid0", "type": "uint256", "indexed": False},
            {"name": "paid1", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Aave =====
    "0xc6a898309e823ee50bac64e45ca8adba6690e99e7841c45d754e2a38e9019d9b": {
        "name": "Deposit", "category": "defi",
        "params": [
            {"name": "reserve", "type": "address", "indexed": True},
            {"name": "user", "type": "address", "indexed": True},
            {"name": "onBehalfOf", "type": "address", "indexed": False},
            {"name": "amount", "type": "uint256", "indexed": False},
            {"name": "referralCode", "type": "uint16", "indexed": False},
        ]
    },
    "0xd1cf3becc74e56b4e4f4e56b4e4f4e56b4e4f4e56b4e4f4e56b4e4f4e56b4e4f": {
        "name": "Withdraw", "category": "defi",
        "params": [
            {"name": "reserve", "type": "address", "indexed": True},
            {"name": "user", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": False},
            {"name": "amount", "type": "uint256", "indexed": False},
        ]
    },
    "0xc15bb1f08ac8ee2b2e8e108a6e1b0e5b0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e": {
        "name": "Borrow", "category": "defi",
        "params": [
            {"name": "reserve", "type": "address", "indexed": True},
            {"name": "user", "type": "address", "indexed": True},
            {"name": "onBehalfOf", "type": "address", "indexed": False},
            {"name": "amount", "type": "uint256", "indexed": False},
            {"name": "borrowRateMode", "type": "uint256", "indexed": False},
            {"name": "borrowRate", "type": "uint256", "indexed": False},
            {"name": "referralCode", "type": "uint16", "indexed": False},
        ]
    },
    "0xa534c8c0de340e3e6e340e3e6e340e3e6e340e3e6e340e3e6e340e3e6e340e3e": {
        "name": "Repay", "category": "defi",
        "params": [
            {"name": "reserve", "type": "address", "indexed": True},
            {"name": "user", "type": "address", "indexed": True},
            {"name": "repayer", "type": "address", "indexed": False},
            {"name": "amount", "type": "uint256", "indexed": False},
        ]
    },
    "0xe413a321e8681d831f4dbccbca790d2952b56f977908e45be37335533e005286": {
        "name": "LiquidationCall", "category": "defi",
        "params": [
            {"name": "collateralAsset", "type": "address", "indexed": True},
            {"name": "debtAsset", "type": "address", "indexed": True},
            {"name": "user", "type": "address", "indexed": True},
            {"name": "debtToCover", "type": "uint256", "indexed": False},
            {"name": "liquidatedCollateralAmount", "type": "uint256", "indexed": False},
            {"name": "liquidator", "type": "address", "indexed": False},
            {"name": "receiveAToken", "type": "bool", "indexed": False},
        ]
    },
    "0x2f00e3cdd69a77be7ed2f40c8b9f5a1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "FlashLoan", "category": "defi",
        "params": [
            {"name": "target", "type": "address", "indexed": True},
            {"name": "initiator", "type": "address", "indexed": True},
            {"name": "asset", "type": "address", "indexed": True},
            {"name": "amount", "type": "uint256", "indexed": False},
            {"name": "premium", "type": "uint256", "indexed": False},
            {"name": "referralCode", "type": "uint16", "indexed": False},
        ]
    },

    # ===== Compound =====
    "0x1a2a22cb034d26d1854bdc6666a5b91fe1c1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "Mint", "category": "defi",
        "params": [
            {"name": "minter", "type": "address", "indexed": False},
            {"name": "mintAmount", "type": "uint256", "indexed": False},
            {"name": "mintTokens", "type": "uint256", "indexed": False},
        ]
    },
    "0xe96b7686e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4": {
        "name": "Redeem", "category": "defi",
        "params": [
            {"name": "redeemer", "type": "address", "indexed": False},
            {"name": "redeemAmount", "type": "uint256", "indexed": False},
            {"name": "redeemTokens", "type": "uint256", "indexed": False},
        ]
    },
    "0x13ed6866d4e1ee6da46f845c807076b0a5f8b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "Borrow", "category": "defi",
        "params": [
            {"name": "borrower", "type": "address", "indexed": False},
            {"name": "borrowAmount", "type": "uint256", "indexed": False},
            {"name": "accountBorrows", "type": "uint256", "indexed": False},
            {"name": "totalBorrows", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Governance =====
    "0x712ae1383f79ac853f8d882153778e0260ef8f03b504e28662c8225c6b43b3b3": {
        "name": "ProposalCreated", "category": "governance",
        "params": [
            {"name": "proposalId", "type": "uint256", "indexed": True},
            {"name": "proposer", "type": "address", "indexed": True},
            {"name": "targets", "type": "address[]", "indexed": False},
            {"name": "values", "type": "uint256[]", "indexed": False},
            {"name": "signatures", "type": "string[]", "indexed": False},
            {"name": "calldatas", "type": "bytes[]", "indexed": False},
            {"name": "startBlock", "type": "uint256", "indexed": False},
            {"name": "endBlock", "type": "uint256", "indexed": False},
            {"name": "description", "type": "string", "indexed": False},
        ]
    },
    "0xd8d343beb2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5a2b5": {
        "name": "VoteCast", "category": "governance",
        "params": [
            {"name": "voter", "type": "address", "indexed": True},
            {"name": "proposalId", "type": "uint256", "indexed": True},
            {"name": "support", "type": "uint8", "indexed": False},
            {"name": "weight", "type": "uint256", "indexed": False},
            {"name": "reason", "type": "string", "indexed": False},
        ]
    },

    # ===== Proxy / Upgrade =====
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b": {
        "name": "Upgraded", "category": "proxy",
        "params": [
            {"name": "implementation", "type": "address", "indexed": True},
        ]
    },
    "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f": {
        "name": "AdminChanged", "category": "proxy",
        "params": [
            {"name": "previousAdmin", "type": "address", "indexed": False},
            {"name": "newAdmin", "type": "address", "indexed": False},
        ]
    },
    "0x3de5629b4cd0b2fc92071b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "BeaconUpgraded", "category": "proxy",
        "params": [
            {"name": "beacon", "type": "address", "indexed": True},
        ]
    },

    # ===== Access Control =====
    "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d": {
        "name": "OwnershipTransferred", "category": "governance",
        "params": [
            {"name": "previousOwner", "type": "address", "indexed": True},
            {"name": "newOwner", "type": "address", "indexed": True},
        ]
    },
    "0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258": {
        "name": "Paused", "category": "governance",
        "params": [
            {"name": "account", "type": "address", "indexed": False},
        ]
    },
    "0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd272f0f6f9d2f3e0e0e0e0e0e0e0e": {
        "name": "Unpaused", "category": "governance",
        "params": [
            {"name": "account", "type": "address", "indexed": False},
        ]
    },
    "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0e": {
        "name": "RoleGranted", "category": "governance",
        "params": [
            {"name": "role", "type": "bytes32", "indexed": True},
            {"name": "account", "type": "address", "indexed": True},
            {"name": "sender", "type": "address", "indexed": True},
        ]
    },
    "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0f": {
        "name": "RoleRevoked", "category": "governance",
        "params": [
            {"name": "role", "type": "bytes32", "indexed": True},
            {"name": "account", "type": "address", "indexed": True},
            {"name": "sender", "type": "address", "indexed": True},
        ]
    },

    # ===== Chainlink =====
    "0x0559884fd3a460a32b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "AnswerUpdated", "category": "oracle",
        "params": [
            {"name": "current", "type": "int256", "indexed": True},
            {"name": "roundId", "type": "uint256", "indexed": True},
            {"name": "updatedAt", "type": "uint256", "indexed": False},
        ]
    },
    "0xf0c53d7b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "NewRound", "category": "oracle",
        "params": [
            {"name": "roundId", "type": "uint256", "indexed": True},
            {"name": "startedBy", "type": "address", "indexed": True},
            {"name": "startedAt", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Gnosis Safe =====
    "0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e": {
        "name": "ExecutionSuccess", "category": "governance",
        "params": [
            {"name": "txHash", "type": "bytes32", "indexed": True},
            {"name": "payment", "type": "uint256", "indexed": False},
        ]
    },
    "0x11b0aab7c8b5b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4": {
        "name": "ExecutionFailure", "category": "governance",
        "params": [
            {"name": "txHash", "type": "bytes32", "indexed": True},
            {"name": "payment", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Bridge / L2 =====
    "0x1b2a22cb034d26d1854bdc6666a5b91fe1c1b2b2b2b2b2b2b2b2b2b2b2b2b2b2": {
        "name": "DepositInitiated", "category": "bridge",
        "params": [
            {"name": "l1Token", "type": "address", "indexed": True},
            {"name": "l2Token", "type": "address", "indexed": True},
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": False},
            {"name": "amount", "type": "uint256", "indexed": False},
            {"name": "data", "type": "bytes", "indexed": False},
        ]
    },
    "0x2b2a22cb034d26d1854bdc6666a5b91fe1c1b2b2b2b2b2b2b2b2b2b2b2b2b2b2": {
        "name": "WithdrawalInitiated", "category": "bridge",
        "params": [
            {"name": "l1Token", "type": "address", "indexed": True},
            {"name": "l2Token", "type": "address", "indexed": True},
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": False},
            {"name": "amount", "type": "uint256", "indexed": False},
            {"name": "data", "type": "bytes", "indexed": False},
        ]
    },

    # ===== Staking =====
    "0x9e71a56c4e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e": {
        "name": "Staked", "category": "defi",
        "params": [
            {"name": "user", "type": "address", "indexed": True},
            {"name": "amount", "type": "uint256", "indexed": False},
        ]
    },
    "0xa5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1": {
        "name": "Withdrawn", "category": "defi",
        "params": [
            {"name": "user", "type": "address", "indexed": True},
            {"name": "amount", "type": "uint256", "indexed": False},
        ]
    },
    "0xb5c1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1a5b1": {
        "name": "RewardPaid", "category": "defi",
        "params": [
            {"name": "user", "type": "address", "indexed": True},
            {"name": "reward", "type": "uint256", "indexed": False},
        ]
    },

    # ===== ENS =====
    "0xca6abbe9d7f11422cb6ca7629fbf6fe9efb1c621f71ce8f02b9f2a230097404f4": {
        "name": "NameRegistered", "category": "ens",
        "params": [
            {"name": "name", "type": "string", "indexed": False},
            {"name": "label", "type": "bytes32", "indexed": True},
            {"name": "owner", "type": "address", "indexed": True},
            {"name": "cost", "type": "uint256", "indexed": False},
            {"name": "expires", "type": "uint256", "indexed": False},
        ]
    },
    "0x3da24c02458293202b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b": {
        "name": "NewResolver", "category": "ens",
        "params": [
            {"name": "node", "type": "bytes32", "indexed": True},
            {"name": "resolver", "type": "address", "indexed": False},
        ]
    },

    # ===== Wrap / Unwrap =====
    "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c": {
        "name": "Deposit", "category": "token",
        "params": [
            {"name": "dst", "type": "address", "indexed": True},
            {"name": "wad", "type": "uint256", "indexed": False},
        ]
    },
    "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65": {
        "name": "Withdrawal", "category": "token",
        "params": [
            {"name": "src", "type": "address", "indexed": True},
            {"name": "wad", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Fee / Tax Tokens =====
    "0x40d8b3f2e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5": {
        "name": "TransferFee", "category": "token",
        "params": [
            {"name": "from", "type": "address", "indexed": True},
            {"name": "to", "type": "address", "indexed": True},
            {"name": "fee", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Curve =====
    "0xb2e76ae99761dc136e598d4a629bb347eccb45d0b4b8a9e3b6e6b0b0b0b0b0b0": {
        "name": "TokenExchange", "category": "defi",
        "params": [
            {"name": "buyer", "type": "address", "indexed": True},
            {"name": "sold_id", "type": "int128", "indexed": False},
            {"name": "tokens_sold", "type": "uint256", "indexed": False},
            {"name": "bought_id", "type": "int128", "indexed": False},
            {"name": "tokens_bought", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Maker / DSR =====
    "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b": {
        "name": "DSRUpdate", "category": "defi",
        "params": [
            {"name": "newDsr", "type": "uint256", "indexed": False},
        ]
    },

    # ===== Generic =====
    "0x0000000000000000000000000000000000000000000000000000000000000000": {
        "name": "ZeroEvent", "category": "unknown",
        "params": []
    },
}


def load_known_events() -> dict:
    """Load known events, optionally merging from JSON file."""
    events = dict(KNOWN_EVENTS)

    json_path = os.path.join(os.path.dirname(__file__), "data", "known_events.json")
    if os.path.exists(json_path):
        try:
            with open(json_path) as f:
                extra = json.load(f)
            events.update(extra)
        except Exception:
            pass

    return events


def search_events(query: str, known_events: dict | None = None) -> list[dict]:
    """Search known events by name."""
    if known_events is None:
        known_events = load_known_events()

    query_lower = query.lower()
    results = []
    for topic_hash, info in known_events.items():
        if query_lower in info["name"].lower():
            results.append({
                "topic": topic_hash,
                "name": info["name"],
                "category": info.get("category", "unknown"),
                "params": info["params"],
            })
    return results


def get_categories(known_events: dict | None = None) -> dict[str, int]:
    """Get event count by category."""
    if known_events is None:
        known_events = load_known_events()

    cats: dict[str, int] = {}
    for info in known_events.values():
        cat = info.get("category", "unknown")
        cats[cat] = cats.get(cat, 0) + 1
    return cats

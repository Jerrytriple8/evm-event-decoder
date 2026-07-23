"""EVM RPC client for fetching transaction receipts and logs."""

import time
import json
import requests


class EVMFetcher:
    """Fetch transaction receipts and logs from EVM nodes."""

    def __init__(self, rpc_url: str, rate_limit: float = 0.1):
        self.rpc_url = rpc_url
        self.rate_limit = rate_limit  # seconds between requests
        self._last_request = 0.0

    def _rpc_call(self, method: str, params: list) -> dict:
        """Make JSON-RPC call with rate limiting."""
        elapsed = time.time() - self._last_request
        if elapsed < self.rate_limit:
            time.sleep(self.rate_limit - elapsed)

        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }

        for attempt in range(3):
            try:
                resp = requests.post(
                    self.rpc_url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=30,
                )
                self._last_request = time.time()
                resp.raise_for_status()
                data = resp.json()

                if "error" in data:
                    raise RuntimeError(f"RPC error: {data['error']}")

                return data.get("result")
            except requests.exceptions.RequestException as e:
                if attempt == 2:
                    raise
                time.sleep(1 * (attempt + 1))

    def get_transaction_receipt(self, tx_hash: str) -> dict:
        """Get transaction receipt including logs."""
        if not tx_hash.startswith("0x"):
            tx_hash = "0x" + tx_hash

        result = self._rpc_call("eth_getTransactionReceipt", [tx_hash])
        if result is None:
            raise ValueError(f"Transaction not found: {tx_hash}")
        return result

    def get_block_by_number(self, block_number: int) -> dict:
        """Get block by number."""
        hex_num = hex(block_number)
        return self._rpc_call("eth_getBlockByNumber", [hex_num, True])

    def get_code(self, address: str) -> str:
        """Get contract bytecode."""
        return self._rpc_call("eth_getCode", [address, "latest"])

    def get_logs(self, from_block: int, to_block: int, address: str = None,
                 topics: list = None) -> list[dict]:
        """Get logs by filter."""
        params = {
            "fromBlock": hex(from_block),
            "toBlock": hex(to_block),
        }
        if address:
            params["address"] = address
        if topics:
            params["topics"] = topics

        return self._rpc_call("eth_getLogs", [params]) or []

    def batch_get_receipts(self, tx_hashes: list[str]) -> list[dict]:
        """Fetch multiple receipts using batch RPC call."""
        batch = []
        for i, h in enumerate(tx_hashes):
            if not h.startswith("0x"):
                h = "0x" + h
            batch.append({
                "jsonrpc": "2.0",
                "method": "eth_getTransactionReceipt",
                "params": [h],
                "id": i + 1,
            })

        # Rate limit
        elapsed = time.time() - self._last_request
        if elapsed < self.rate_limit:
            time.sleep(self.rate_limit - elapsed)

        resp = requests.post(
            self.rpc_url,
            json=batch,
            headers={"Content-Type": "application/json"},
            timeout=60,
        )
        self._last_request = time.time()
        resp.raise_for_status()

        results = resp.json()
        if not isinstance(results, list):
            results = [results]

        return [r.get("result") for r in results if "result" in r]


def query_4byte(sig_hash: str) -> list[str]:
    """Query 4bytes.directory for event signature matches."""
    clean = sig_hash.lower()
    if clean.startswith("0x"):
        clean = clean[2:]

    try:
        resp = requests.get(
            f"https://www.4byte.directory/api/v1/event-signatures/?hex_signature=0x{clean}&format=json",
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            return [r["text_signature"] for r in data.get("results", [])]
    except Exception:
        pass

    return []

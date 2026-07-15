#!/usr/bin/env python3
"""EVM Event Decoder CLI - decode raw EVM event logs."""

import json
import sys
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax
from rich import box

from decoder_core import (
    decode_log,
    decode_log_from_receipt,
    decode_tx_receipt,
    batch_decode,
    topic0_to_sig,
    KNOWN_EVENTS,
)

console = Console()


def format_value_display(val):
    """Format a value for terminal display."""
    if val is None:
        return "[dim]null[/dim]"
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, int):
        if val > 10**18:
            return f"{val} ({val / 10**18:.4f} ETH equiv)"
        return str(val)
    return str(val)


def print_decoded_log(decoded, index=None):
    """Pretty-print a decoded log."""
    title = decoded.get("event_name", "Unknown Event")
    if index is not None:
        title = f"Log #{index}: {title}"

    if decoded.get("error"):
        console.print(Panel(
            f"[red]Error: {decoded['error']}[/red]\n"
            f"topic0: {decoded.get('topic0', 'N/A')}",
            title=title,
            border_style="red",
        ))
        return

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan")
    table.add_column("Param", style="bold")
    table.add_column("Type")
    table.add_column("Indexed")
    table.add_column("Value")

    for p in decoded.get("params", []):
        indexed_str = "[green]✓[/green]" if p.get("indexed") else ""
        val_str = format_value_display(p.get("value"))
        table.add_row(
            p.get("name", "?"),
            p.get("type", "?"),
            indexed_str,
            val_str,
        )

    contract = decoded.get("contract_address", "")
    sig = decoded.get("signature", "")
    subtitle_parts = []
    if contract:
        subtitle_parts.append(f"Contract: {contract}")
    if sig:
        subtitle_parts.append(f"Sig: {sig}")

    console.print(Panel(
        table,
        title=title,
        subtitle=" | ".join(subtitle_parts) if subtitle_parts else None,
        border_style="green",
    ))


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """EVM Event Decoder - decode raw EVM event logs.

    Decode blockchain event logs from raw hex data, transaction hashes,
    or batch files. Looks up event signatures on 4byte.directory and
    decodes parameters automatically.
    """
    pass


@cli.command()
@click.option("--topic0", "-t0", required=True, help="Event topic0 (keccak256 of signature)")
@click.option("--topic1", "-t1", default=None, help="Topic1 (indexed param)")
@click.option("--topic2", "-t2", default=None, help="Topic2 (indexed param)")
@click.option("--topic3", "-t3", default=None, help="Topic3 (indexed param)")
@click.option("--data", "-d", default="0x", help="Non-indexed data hex")
@click.option("--address", "-a", default=None, help="Contract address")
@click.option("--abi", default=None, type=click.Path(exists=True), help="ABI file for decoding")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
def decode(topic0, topic1, topic2, topic3, data, address, abi, as_json):
    """Decode a single event log from raw hex values."""
    result = decode_log(topic0, topic1, topic2, topic3, data, address, abi)

    if as_json:
        click.echo(json.dumps(result, indent=2, default=str))
    else:
        print_decoded_log(result)


@cli.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--abi", default=None, type=click.Path(exists=True), help="ABI file for decoding")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
def batch(file_path, abi, as_json):
    """Decode multiple events from a JSON file.

    File should contain a JSON array of log objects, each with
    at minimum a topic0 field. Optional: topic1-3, data, address.
    """
    with open(file_path) as f:
        logs = json.load(f)

    if not isinstance(logs, list):
        console.print("[red]Error: file must contain a JSON array[/red]")
        sys.exit(1)

    results = batch_decode(logs, abi)

    if as_json:
        click.echo(json.dumps(results, indent=2, default=str))
    else:
        console.print(f"\n[bold]Decoded {len(results)} events:[/bold]\n")
        for i, decoded in enumerate(results):
            print_decoded_log(decoded, index=i)
            console.print()


@cli.command()
@click.argument("tx_hash")
@click.option("--rpc", "-r", required=True, help="EVM RPC endpoint URL")
@click.option("--abi", default=None, type=click.Path(exists=True), help="ABI file for decoding")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
def tx(tx_hash, rpc, abi, as_json):
    """Decode all event logs from a transaction hash.

    Fetches the transaction receipt from the RPC endpoint and
    decodes all contained event logs.
    """
    try:
        results = decode_tx_receipt(rpc, tx_hash, abi)
    except Exception as e:
        console.print(f"[red]Error fetching receipt: {e}[/red]")
        sys.exit(1)

    if as_json:
        click.echo(json.dumps(results, indent=2, default=str))
    else:
        console.print(f"\n[bold]Transaction {tx_hash}[/bold]")
        console.print(f"[dim]Found {len(results)} log(s)[/dim]\n")
        for i, decoded in enumerate(results):
            print_decoded_log(decoded, index=i)
            console.print()


@cli.command()
@click.argument("signature")
def lookup(signature):
    """Look up an event signature's topic0 hash.

    Example: evdec lookup 'Transfer(address,address,uint256)'
    """
    from decoder_core import compute_topic0, SIG_TO_TOPIC0

    topic0 = compute_topic0(signature)
    console.print(f"\n[bold]Signature:[/bold] {signature}")
    console.print(f"[bold]topic0:[/bold]     {topic0}")

    # Check if known
    if topic0.lower() in {k.lower(): v for k, v in KNOWN_EVENTS.items()}:
        console.print("[green]Known event ✓[/green]")
    else:
        found = topic0_to_sig(topic0, use_4byte=True)
        if found:
            console.print(f"[yellow]Found on 4byte.directory:[/yellow] {found}")
        else:
            console.print("[dim]Not found in known events or 4byte.directory[/dim]")
    console.print()


@cli.command()
def known():
    """List all built-in known event signatures."""
    table = Table(title="Known Event Signatures", box=box.ROUNDED)
    table.add_column("Event", style="bold")
    table.add_column("Signature")
    table.add_column("topic0", style="dim")

    seen = set()
    for topic0, sig in KNOWN_EVENTS.items():
        if sig in seen:
            continue
        seen.add(sig)
        name = sig.split("(")[0]
        table.add_row(name, sig, topic0[:18] + "...")

    console.print(table)


if __name__ == "__main__":
    cli()

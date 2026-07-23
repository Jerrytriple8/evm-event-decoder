"""Rich terminal reporter for decoded EVM events."""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.columns import Columns
import json


CATEGORY_COLORS = {
    "token": "green",
    "nft": "cyan",
    "defi": "yellow",
    "governance": "magenta",
    "proxy": "blue",
    "bridge": "bright_cyan",
    "oracle": "bright_yellow",
    "ens": "bright_green",
    "unknown": "dim",
}

CATEGORY_ICONS = {
    "token": "$",
    "nft": "*",
    "defi": "~",
    "governance": "#",
    "proxy": ">",
    "bridge": "=",
    "oracle": "?",
    "ens": "@",
    "unknown": ".",
}


def format_value(val) -> str:
    """Format a decoded value for display."""
    if val is None:
        return "[dim]null[/dim]"
    if isinstance(val, dict) and "_keccak256" in val:
        return f"[dim]keccak256:[/dim]{val['_keccak256'][:18]}..."
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, int):
        if val > 10**18:
            eth = val / 10**18
            return f"{val:,} ([dim]{eth:.4f} ETH[/dim])"
        return f"{val:,}"
    if isinstance(val, str) and val.startswith("0x") and len(val) == 42:
        return val  # address
    return str(val)


def print_decoded_logs(logs: list[dict], verbose: bool = False):
    """Print decoded logs as a rich table."""
    console = Console()

    if not logs:
        console.print("[dim]No logs found.[/dim]")
        return

    for i, log in enumerate(logs):
        cat = log.get("category", "unknown")
        color = CATEGORY_COLORS.get(cat, "dim")
        icon = CATEGORY_ICONS.get(cat, ".")

        # Header panel
        event_name = log.get("event", "Unknown")
        header = Text()
        header.append(f" {icon} ", style=f"bold {color}")
        header.append(event_name, style=f"bold {color}")
        header.append(f"  [{cat}]", style="dim")
        header.append(f"  @ {log['address'][:10]}...{log['address'][-6:]}", style="dim")

        # Parameters table
        table = Table(show_header=True, header_style="bold", box=None, padding=(0, 2))
        table.add_column("Param", style="bold", min_width=12)
        table.add_column("Type", style="dim", min_width=10)
        table.add_column("Value", min_width=30)
        table.add_column("Indexed", style="dim", justify="center")

        for param in log.get("params", []):
            val_str = format_value(param["value"])
            indexed = "[green]yes[/green]" if param.get("indexed") else "[dim]no[/dim]"

            if param.get("is_hash"):
                val_str += "  [yellow](hashed — indexed string/bytes)[/yellow]"

            table.add_row(
                param["name"],
                param["type"],
                val_str,
                indexed,
            )

        # Compose panel
        panel_content = table

        if verbose:
            raw_table = Table(show_header=False, box=None, padding=(0, 1))
            raw_table.add_column("Field", style="dim")
            raw_table.add_column("Value", style="dim")
            raw_table.add_row("sig_hash", log.get("sig_hash", "N/A"))
            raw_table.add_row("raw_data", log.get("raw_data", "0x")[:66] + "...")
            for j, t in enumerate(log.get("raw_topics", [])):
                raw_table.add_row(f"topic[{j}]", t[:34] + "..." if len(t) > 34 else t)
            panel_content = Columns([table, raw_table])

        console.print(Panel(panel_content, title=header, border_style=color))

    # Summary
    cats = {}
    for log in logs:
        cat = log.get("category", "unknown")
        cats[cat] = cats.get(cat, 0) + 1

    summary_parts = []
    for cat, count in sorted(cats.items()):
        color = CATEGORY_COLORS.get(cat, "dim")
        summary_parts.append(f"[{color}]{count} {cat}[/{color}]")

    console.print(f"\n  Total: {len(logs)} events — {', '.join(summary_parts)}")


def print_json(logs: list[dict]):
    """Print decoded logs as JSON."""
    # Clean up for JSON serialization
    clean_logs = []
    for log in logs:
        clean = {
            "event": log.get("event"),
            "category": log.get("category"),
            "address": log.get("address"),
            "sig_hash": log.get("sig_hash"),
            "params": [],
        }
        for p in log.get("params", []):
            cp = {
                "name": p["name"],
                "type": p["type"],
                "indexed": p.get("indexed", False),
            }
            val = p["value"]
            if isinstance(val, dict) and "_keccak256" in val:
                cp["value"] = val["_keccak256"]
                cp["is_hash"] = True
            elif isinstance(val, int):
                cp["value"] = str(val)
                cp["value_int"] = val
            else:
                cp["value"] = val
            clean["params"].append(cp)
        clean_logs.append(clean)

    print(json.dumps(clean_logs, indent=2))


def print_search_results(results: list[dict]):
    """Print event search results."""
    console = Console()

    if not results:
        console.print("[dim]No matching events found.[/dim]")
        return

    table = Table(title="Event Signature Search Results", show_header=True, header_style="bold")
    table.add_column("Name", style="bold")
    table.add_column("Category", style="dim")
    table.add_column("Topic Hash", style="cyan")
    table.add_column("Parameters")

    for r in results:
        params_str = ", ".join(
            f"{'indexed ' if p.get('indexed') else ''}{p['type']} {p['name']}"
            for p in r["params"]
        ) or "[dim]none[/dim]"

        table.add_row(
            r["name"],
            r["category"],
            r["topic"][:18] + "...",
            params_str,
        )

    console.print(table)
    console.print(f"\n  Found {len(results)} matching events")


def print_category_stats(known_events: dict):
    """Print category statistics."""
    console = Console()
    cats = {}
    for info in known_events.values():
        cat = info.get("category", "unknown")
        cats[cat] = cats.get(cat, 0) + 1

    table = Table(title="Known Event Categories", show_header=True, header_style="bold")
    table.add_column("Category", style="bold")
    table.add_column("Count", justify="right")
    table.add_column("Bar")

    for cat, count in sorted(cats.items(), key=lambda x: -x[1]):
        color = CATEGORY_COLORS.get(cat, "dim")
        bar = "█" * min(count // 2, 40)
        table.add_row(
            f"[{color}]{cat}[/{color}]",
            str(count),
            f"[{color}]{bar}[/{color}]",
        )

    table.add_section()
    table.add_row("TOTAL", str(sum(cats.values())), "")

    console.print(table)

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from bytereborn import __version__
from bytereborn.core.models import RecoveryReport
from bytereborn.detectors.bytecode import inspect_bytecode_file
from bytereborn.detectors.formats import detect
from bytereborn.engines.adapters import (
    COMPATIBILITY,
    engine_availability,
    inspect_pyc_in_subprocess,
)
from bytereborn.extractors.zipfiles import extract_zip
from bytereborn.recovery.pipeline import recover as run_recovery
from bytereborn.reports.writers import write_html, write_json

app = typer.Typer(
    no_args_is_help=True,
    invoke_without_command=True,
    help="Recover Python source from bytecode and supported containers.",
)
console = Console()


def _report_json(report: RecoveryReport) -> dict:
    return report.to_dict()


def _handle_error(exc: Exception) -> None:
    console.print(f"[red]Error:[/red] {exc}")
    if logging.getLogger().isEnabledFor(logging.DEBUG):
        logging.exception("command failed")


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", help="Show version and exit.")] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable terminal colors.")] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show diagnostic details.")
    ] = False,
) -> None:
    if no_color:
        console.no_color = True
        console.color_system = None
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s %(name)s: %(message)s")
    if version:
        console.print(__version__)
        raise typer.Exit()


@app.command()
def analyze(
    input_path: Annotated[Path, typer.Argument(exists=True, readable=True)],
    json_output: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Identify a file format and display supporting evidence."""
    try:
        result = detect(input_path)
        if json_output:
            sys.stdout.write(json.dumps(result.to_dict(), indent=2) + "\n")
            return
        console.print(f"[bold]Format:[/bold] {result.format.value}")
        console.print(f"[bold]Confidence:[/bold] {result.confidence:.0%}")
        console.print(f"[bold]Python:[/bold] {result.python_version or 'unknown'}")
        console.print(f"[bold]Packaging:[/bold] {result.packaging or 'unknown'}")
        console.print(f"[bold]Architecture:[/bold] {result.architecture or 'unknown'}")
        for item in result.evidence:
            console.print(f"  • {item}")
        for item in result.warnings:
            console.print(f"[yellow]Warning:[/yellow] {item}")
    except (OSError, ValueError) as exc:
        _handle_error(exc)
        raise typer.Exit(2) from exc


@app.command()
def recover(
    input_path: Annotated[Path, typer.Argument(exists=True, readable=True)],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("bytereborn-output"),
    engine: Annotated[str | None, typer.Option("--engine")] = None,
    recursive: Annotated[bool, typer.Option("--recursive", "-r")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
    timeout: Annotated[int, typer.Option("--timeout", min=1, max=3600)] = 60,
    workers: Annotated[int, typer.Option("--workers", min=1, max=64)] = 1,
    keep_bytecode: Annotated[bool, typer.Option("--keep-bytecode/--discard-bytecode")] = True,
    overwrite: Annotated[bool, typer.Option("--overwrite")] = False,
) -> None:
    """Recover Python source from a bytecode file, archive, or directory."""
    if output.exists() and (not output.is_dir() or any(output.iterdir())) and not overwrite:
        console.print(
            f"[red]Error:[/red] output directory is not empty: {output} (use --overwrite)"
        )
        raise typer.Exit(2)
    try:
        with console.status(f"Recovering {input_path}..."):
            report = run_recovery(
                input_path,
                output,
                recursive=recursive,
                engine=engine,
                timeout=timeout,
                keep_bytecode=keep_bytecode,
                workers=workers,
                overwrite=overwrite,
            )
        output.mkdir(parents=True, exist_ok=True)
        write_json(report, output / "report.json")
        write_html(report, output / "report.html")
        if json_output:
            sys.stdout.write(json.dumps(_report_json(report), indent=2) + "\n")
        else:
            table = Table(title="ByteReborn recovery summary")
            table.add_column("Module")
            table.add_column("Status")
            table.add_column("Engine")
            for module in report.modules:
                table.add_row(module.input_path, module.status.value, module.engine or "-")
            console.print(table)
            for warning in report.warnings:
                console.print(f"[yellow]Warning:[/yellow] {warning}")
            console.print(f"Report: {output / 'report.html'}")
        if report.errors or any(
            module.status.value in {"failed", "unsupported"} for module in report.modules
        ):
            raise typer.Exit(1)
    except typer.Exit:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        _handle_error(exc)
        raise typer.Exit(2) from exc


@app.command()
def extract(
    input_path: Annotated[Path, typer.Argument(exists=True, readable=True)],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("bytereborn-extracted"),
    overwrite: Annotated[bool, typer.Option("--overwrite")] = False,
) -> None:
    """Safely extract a supported ZIP-family archive."""
    if output.exists() and (not output.is_dir() or any(output.iterdir())) and not overwrite:
        console.print("[red]Error:[/red] output directory is not empty (use --overwrite)")
        raise typer.Exit(2)
    try:
        files = extract_zip(input_path, output, overwrite=overwrite)
        console.print(f"Extracted {len(files)} files to {output}")
    except (OSError, ValueError) as exc:
        _handle_error(exc)
        raise typer.Exit(2) from exc


@app.command()
def inspect(input_path: Annotated[Path, typer.Argument(exists=True, readable=True)]) -> None:
    """Inspect a Python bytecode header without executing the file."""
    try:
        info = inspect_bytecode_file(input_path)
    except OSError as exc:
        _handle_error(exc)
        raise typer.Exit(2) from exc
    console.print(f"Valid header: {info.valid_header}")
    console.print(f"Python version: {info.version or 'unknown'}")
    console.print(f"Magic: {info.magic.hex() if info.magic else 'unknown'}")
    console.print(f"Header size: {info.header_size or 'unknown'}")
    if info.reason:
        console.print(f"Reason: {info.reason}")
    if not info.valid_header:
        raise typer.Exit(1)


@app.command()
def disassemble(
    input_path: Annotated[Path, typer.Argument(exists=True, readable=True)],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    timeout: Annotated[int, typer.Option("--timeout", min=1, max=3600)] = 30,
) -> None:
    """Disassemble current-interpreter bytecode in a bounded subprocess."""
    try:
        listing = inspect_pyc_in_subprocess(input_path, timeout)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(listing, encoding="utf-8")
        else:
            console.print(listing, markup=False)
    except (OSError, ValueError, TimeoutError) as exc:
        _handle_error(exc)
        raise typer.Exit(1) from exc


@app.command()
def doctor() -> None:
    """Show optional engine and runtime availability."""
    console.print(f"Python {sys.version.split()[0]} · ByteReborn {__version__}")
    for name, installed in engine_availability().items():
        console.print(f"{name}: {'available' if installed else 'not installed'}")


@app.command()
def engines() -> None:
    """List engine compatibility and availability."""
    table = Table(title="Decompiler engine compatibility")
    table.add_column("Engine")
    table.add_column("Compatibility")
    table.add_column("Installed")
    available = engine_availability()
    for name, compatibility in COMPATIBILITY.items():
        table.add_row(name, compatibility, "yes" if available[name] else "no")
    console.print(table)


if __name__ == "__main__":
    app()

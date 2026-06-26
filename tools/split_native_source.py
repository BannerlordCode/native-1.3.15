#!/usr/bin/env python3
"""Split the Ghidra C export for TaleWorlds.Native.dll into readable modules.

The source export is intentionally kept traceable: function bodies are not
rewritten, guessed, or renamed unless the decompiler already emitted a stable
symbol. The generated files add module boundaries, indexes, and conservative
metadata so the code can be browsed and reviewed without opening a single
60 MB translation unit.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


FUNCTION_DECL_RE = re.compile(
    r"^(?P<return>[A-Za-z_][A-Za-z0-9_:\s\*\[\]\(\),]*?\s+[*\s]*)"
    r"(?P<name>FUN_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\s*\("
)
HEADER_DECL_RE = re.compile(
    r"^\s*[^#/\n][^;\n]*\b(?P<name>FUN_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*;"
)
ENGINE_METHOD_RE = re.compile(r'\[EngineMethod\("([^"]+)"')
RELATIVE_ADDRESS_RE = re.compile(r"//\s*0x([0-9a-fA-F]+)\s+\d+\s+([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True)
class Module:
    file_name: str
    title: str
    address_start: int | None
    address_end: int | None
    note: str

    def contains(self, address: int | None, name: str) -> bool:
        if name in NAMED_BRIDGE_FUNCTIONS and self.file_name == "02_managed_bridge.c":
            return True
        if address is None:
            return self.file_name == "99_unclassified.c"
        if self.address_start is None:
            return False
        if self.address_end is None:
            return self.address_start <= address
        return self.address_start <= address < self.address_end


MODULES: tuple[Module, ...] = (
    Module(
        "01_startup_crt.c",
        "Startup and CRT range",
        0x180000000,
        0x180100000,
        "Decompiler address range 0x180000000-0x1800fffff. Mostly startup, CRT, low-level helper code.",
    ),
    Module(
        "02_managed_bridge.c",
        "Named managed bridge exports",
        None,
        None,
        "Stable exports and callbacks used by the managed/native bridge.",
    ),
    Module(
        "03_engine_runtime.c",
        "Engine runtime range",
        0x180100000,
        0x180200000,
        "Decompiler address range 0x180100000-0x1801fffff. Treat names as address-stable placeholders.",
    ),
    Module(
        "04_physics_range.c",
        "Physics-adjacent range",
        0x180200000,
        0x180300000,
        "Decompiler address range 0x180200000-0x1802fffff. Range name is heuristic.",
    ),
    Module(
        "05_animation_range.c",
        "Animation-adjacent range",
        0x180300000,
        0x180400000,
        "Decompiler address range 0x180300000-0x1803fffff. Range name is heuristic.",
    ),
    Module(
        "06_mission_range.c",
        "Mission-adjacent range",
        0x180400000,
        0x180500000,
        "Decompiler address range 0x180400000-0x1804fffff. Range name is heuristic.",
    ),
    Module(
        "07_scene_range.c",
        "Scene-adjacent range",
        0x180500000,
        0x180600000,
        "Decompiler address range 0x180500000-0x1805fffff. Range name is heuristic.",
    ),
    Module(
        "08_audio_range.c",
        "Audio-adjacent range",
        0x180600000,
        0x180700000,
        "Decompiler address range 0x180600000-0x1806fffff. Range name is heuristic.",
    ),
    Module(
        "09_network_range.c",
        "Network-adjacent range",
        0x180700000,
        0x180800000,
        "Decompiler address range 0x180700000-0x1807fffff. Range name is heuristic.",
    ),
    Module(
        "10_late_runtime_range.c",
        "Late runtime and utilities range",
        0x180800000,
        None,
        "Decompiler address range 0x180800000 and above.",
    ),
    Module(
        "99_unclassified.c",
        "Unclassified named functions",
        None,
        None,
        "Functions without an address that could not be placed in another module.",
    ),
)

NAMED_BRIDGE_FUNCTIONS = {
    "DllMain",
    "WotsMain",
    "WotsMainNative",
    "WotsMainNativeCoreCLR",
    "WotsMainNativeSDLL",
    "WotsMainSDLL",
    "pass_managed_library_callback_method_pointers",
    "pass_managed_initialize_method_pointer",
    "pass_controller_methods",
    "tls_callback_0",
    "tls_callback_1",
}

KEYWORD_NAMES = {
    "if",
    "for",
    "while",
    "switch",
    "return",
    "sizeof",
}


@dataclass
class FunctionRecord:
    name: str
    address: int | None
    start_line: int
    end_line: int
    module: Module
    text: list[str]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    script_dir = Path(__file__).resolve().parent
    default_source = script_dir.parent
    parser.add_argument("--source-dir", type=Path, default=default_source)
    parser.add_argument("--output-dir", type=Path, default=default_source / "src")
    parser.add_argument("--mirror-output-dir", type=Path, action="append", default=[])
    parser.add_argument("--managed-source-root", type=Path, default=None)
    return parser.parse_args()


def read_header_function_names(header_path: Path) -> set[str]:
    names: set[str] = set()
    with header_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = HEADER_DECL_RE.match(line)
            if match:
                name = match.group("name")
                if name not in KEYWORD_NAMES:
                    names.add(name)
    return names


def find_function_starts(lines: list[str], known_names: set[str]) -> list[int]:
    starts: list[int] = []

    for index, line in enumerate(lines):
        if line[:1].isspace():
            continue

        match = FUNCTION_DECL_RE.match(line)
        if not match:
            continue

        name = match.group("name")
        if name not in known_names and not name.startswith("FUN_"):
            continue

        if not has_definition_body(lines, index):
            continue

        starts.append(index)

    return sorted(set(starts))


def has_definition_body(lines: list[str], start: int) -> bool:
    """Return True when a top-level signature is followed by a C body.

    Ghidra writes multi-line signatures with the opening brace on its own line:

        void FUN_...(longlong param_1,
                    int param_2)

        {

    Using brace depth is brittle on this export because recovered constructs and
    comments can contain unmatched brace-looking text. A short look-ahead is
    enough to distinguish definitions from declarations.
    """

    for line in lines[start : min(start + 24, len(lines))]:
        stripped = line.strip()
        if stripped.endswith(";"):
            return False
        if stripped == "{" or "{" in stripped:
            return True
    return False


def extract_name(first_line: str) -> str:
    match = FUNCTION_DECL_RE.match(first_line)
    if not match:
        raise ValueError(f"Cannot extract function name from: {first_line!r}")
    return match.group("name")


def address_for(name: str, text: Iterable[str]) -> int | None:
    if name.startswith("FUN_"):
        return int(name[4:], 16)

    for line in list(text)[:12]:
        match = RELATIVE_ADDRESS_RE.search(line)
        if match and match.group(2) == name:
            relative = int(match.group(1), 16)
            return 0x180000000 + relative
    return None


def module_for(address: int | None, name: str) -> Module:
    if name in NAMED_BRIDGE_FUNCTIONS:
        for module in MODULES:
            if module.file_name == "02_managed_bridge.c":
                return module

    for module in MODULES:
        if module.contains(address, name):
            return module
    return MODULES[-1]


def split_functions(c_path: Path, h_path: Path) -> tuple[list[str], list[FunctionRecord]]:
    known_names = read_header_function_names(h_path)
    lines = c_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    starts = find_function_starts(lines, known_names)
    if not starts:
        raise RuntimeError("No function definitions found")

    preamble = lines[: starts[0]]
    records: list[FunctionRecord] = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        text = lines[start:end]
        name = extract_name(text[0])
        address = address_for(name, text)
        module = module_for(address, name)
        records.append(
            FunctionRecord(
                name=name,
                address=address,
                start_line=start + 1,
                end_line=end,
                module=module,
                text=text,
            )
        )

    return preamble, records


def clean_output_dir(path: Path) -> None:
    path = path.resolve()
    if path.exists():
        if path.name != "src":
            raise RuntimeError(f"Refusing to delete non-src output directory: {path}")
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def write_split_header(output_dir: Path) -> None:
    (output_dir / "TaleWorlds.Native.Split.h").write_text(
        """/*
 * Generated wrapper header for the split TaleWorlds.Native.dll source.
 * Include this header from module files instead of including the raw
 * decompiler header directly.
 */

#ifndef TALEWORLDS_NATIVE_SPLIT_H
#define TALEWORLDS_NATIVE_SPLIT_H

#include "../TaleWorlds.Native.dll.h"
#include "00_readable_aliases.h"

#endif
""",
        encoding="utf-8",
    )


def write_alias_header(output_dir: Path, records: list[FunctionRecord]) -> None:
    exported = [record for record in records if record.name in NAMED_BRIDGE_FUNCTIONS]
    lines = [
        "/*",
        " * Conservative readability aliases for the Ghidra export.",
        " *",
        " * These aliases do not guess gameplay semantics. They document the",
        " * decompiler naming scheme and preserve the original address names.",
        " */",
        "",
        "#ifndef TALEWORLDS_NATIVE_READABLE_ALIASES_H",
        "#define TALEWORLDS_NATIVE_READABLE_ALIASES_H",
        "",
        "typedef undefined1 tw_u8_unknown;",
        "typedef undefined2 tw_u16_unknown;",
        "typedef undefined4 tw_u32_unknown;",
        "typedef undefined8 tw_u64_unknown;",
        "",
        "/* Stable named exports observed in the decompiled header/source. */",
    ]
    for record in sorted(exported, key=lambda item: (item.address or 0, item.name)):
        address = format_address(record.address)
        lines.append(f"/* {address} {record.name} */")

    lines.extend(
        [
            "",
            "/*",
            " * Naming guide:",
            " *   FUN_180xxxxxx  - function named by virtual address",
            " *   DAT_180xxxxxx  - data symbol named by virtual address",
            " *   LAB_180xxxxxx  - local jump target label",
            " *   param_N/local_N - decompiler parameters and stack locals",
            " */",
            "",
            "#endif",
            "",
        ]
    )
    (output_dir / "00_readable_aliases.h").write_text("\n".join(lines), encoding="utf-8")


def write_global_data(output_dir: Path, preamble: list[str]) -> None:
    text = [
        '#include "TaleWorlds.Native.Split.h"\n',
        "\n",
        "/*\n",
        " * Global data declarations emitted before the first decompiled function.\n",
        " * The original symbol names are preserved for address traceability.\n",
        " */\n",
        "\n",
    ]
    text.extend(preamble)
    (output_dir / "00_global_data.c").write_text("".join(text), encoding="utf-8")


def format_address(address: int | None) -> str:
    if address is None:
        return "unknown"
    return f"0x{address:09x}"


def write_module_files(output_dir: Path, records: list[FunctionRecord]) -> None:
    records_by_module: dict[str, list[FunctionRecord]] = {module.file_name: [] for module in MODULES}
    for record in records:
        records_by_module[record.module.file_name].append(record)

    for module in MODULES:
        module_records = records_by_module[module.file_name]
        lines = [
            '#include "TaleWorlds.Native.Split.h"\n',
            "\n",
            "/*\n",
            f" * {module.title}\n",
            f" * {module.note}\n",
            f" * Function count: {len(module_records)}\n",
            " */\n",
            "\n",
        ]
        for record in module_records:
            lines.extend(
                [
                    "\n",
                    "/* -------------------------------------------------------------------------\n",
                    f" * {record.name}\n",
                    f" * Address: {format_address(record.address)}\n",
                    f" * Original source lines: {record.start_line}-{record.end_line}\n",
                    " * ------------------------------------------------------------------------- */\n",
                ]
            )
            lines.extend(record.text)
        (output_dir / module.file_name).write_text("".join(lines), encoding="utf-8")


def write_function_index(output_dir: Path, records: list[FunctionRecord]) -> None:
    lines = [
        "# TaleWorlds.Native.dll v1.3.15 Function Index",
        "",
        "Generated from `TaleWorlds.Native.dll.c` and `TaleWorlds.Native.dll.h`.",
        "",
        "| Address | Function | Module | Source lines |",
        "|---:|---|---|---:|",
    ]
    for record in sorted(records, key=lambda item: (item.address is None, item.address or 0, item.name)):
        lines.append(
            f"| {format_address(record.address)} | `{record.name}` | `{record.module.file_name}` | {record.start_line}-{record.end_line} |"
        )
    lines.append("")
    (output_dir / "FUNCTION_INDEX.md").write_text("\n".join(lines), encoding="utf-8")


def write_summary(output_dir: Path, records: list[FunctionRecord], preamble: list[str]) -> None:
    by_module: dict[str, int] = {module.file_name: 0 for module in MODULES}
    for record in records:
        by_module[record.module.file_name] += 1
    lines = [
        "# Split Source Summary",
        "",
        "This directory is generated by `tools/split_native_source.py`.",
        "",
        "The generated code preserves the Ghidra output and adds file boundaries,",
        "function headers, and indexes. Function names are not guessed.",
        "",
        f"- Global preamble lines: {len(preamble)}",
        f"- Function definitions: {len(records)}",
        "",
        "## Modules",
        "",
        "| File | Functions | Notes |",
        "|---|---:|---|",
    ]
    for module in MODULES:
        lines.append(f"| `{module.file_name}` | {by_module[module.file_name]} | {module.note} |")
    lines.append("")
    (output_dir / "README.md").write_text("\n".join(lines), encoding="utf-8")


def extract_engine_methods(managed_root: Path) -> list[tuple[str, str]]:
    methods: list[tuple[str, str]] = []
    if not managed_root or not managed_root.exists():
        return methods
    for path in managed_root.rglob("*.cs"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for method in ENGINE_METHOD_RE.findall(text):
            methods.append((method, str(path.relative_to(managed_root)).replace(os.sep, "/")))
    return sorted(set(methods))


def write_engine_methods(output_dir: Path, managed_root: Path | None) -> None:
    if managed_root is None:
        return
    methods = extract_engine_methods(managed_root)
    lines = [
        "# Managed EngineMethod Names",
        "",
        "These names come from the decompiled managed C# layer. They are useful",
        "for manual cross-reference work, but this generator does not assign them",
        "to native addresses unless the native source already proves the mapping.",
        "",
        "| EngineMethod | Managed file |",
        "|---|---|",
    ]
    for method, file_name in methods:
        lines.append(f"| `{method}` | `{file_name}` |")
    lines.append("")
    (output_dir / "MANAGED_ENGINE_METHODS.md").write_text("\n".join(lines), encoding="utf-8")


def copy_to_mirror(output_dir: Path, mirror_dir: Path) -> None:
    mirror_dir = mirror_dir.resolve()
    clean_output_dir(mirror_dir)
    for item in output_dir.iterdir():
        target = mirror_dir / item.name
        if item.is_dir():
            shutil.copytree(item, target)
        else:
            shutil.copy2(item, target)


def main() -> None:
    args = parse_args()
    source_dir = args.source_dir.resolve()
    output_dir = args.output_dir.resolve()
    c_path = source_dir / "TaleWorlds.Native.dll.c"
    h_path = source_dir / "TaleWorlds.Native.dll.h"
    if not c_path.exists() or not h_path.exists():
        raise FileNotFoundError(f"Expected {c_path} and {h_path}")

    clean_output_dir(output_dir)
    preamble, records = split_functions(c_path, h_path)

    write_split_header(output_dir)
    write_alias_header(output_dir, records)
    write_global_data(output_dir, preamble)
    write_module_files(output_dir, records)
    write_function_index(output_dir, records)
    write_summary(output_dir, records, preamble)
    write_engine_methods(output_dir, args.managed_source_root.resolve() if args.managed_source_root else None)

    for mirror_dir in args.mirror_output_dir:
        copy_to_mirror(output_dir, mirror_dir)

    print(f"Wrote {len(records)} functions to {output_dir}")
    if args.mirror_output_dir:
        mirrors = ", ".join(str(path.resolve()) for path in args.mirror_output_dir)
        print(f"Mirrored output to {mirrors}")


if __name__ == "__main__":
    main()

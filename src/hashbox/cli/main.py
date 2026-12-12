"""Small operator CLI for run-owned Secure Boot CVM groups."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Sequence

from hashbox.operation import progress, state, timing
from hashbox.project.config import ConfigError, VM_SIZE, load_azure_profile
from hashbox.project.root import repository_root
from hashbox.project.setup import configure, current_ssh_source
from hashbox.providers.azure import access
from hashbox.providers.azure import demo
from hashbox.providers.azure import measurements
from hashbox.source import attestor


SMALL_BUILDER = "Standard_D8ds_v5"
FAST_BUILDER = "Standard_D32s_v5"


def _builder_size_argument(value: str) -> str:
    if VM_SIZE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("builder size must be an Azure Standard_* VM SKU")
    return value


def _build_time_estimate(size: str) -> str:
    """Describe the cold Guix image stage, not the full Azure demo."""
    if size == SMALL_BUILDER:
        return "pending the first cold D8ds measurement"
    if size == FAST_BUILDER:
        return "about 25–30 min"
    return "no time guide for this size"


def _select_builder_size(requested: str | None) -> str:
    """Choose a builder before any Azure effects, using the small size by default."""
    selected = requested or os.environ.get("HASHBOX_DEMO_BUILDER_SIZE")
    if selected is None:
        print("Choose a builder size:")
        print(f"  1. {SMALL_BUILDER} [default]")
        print(f"  2. {FAST_BUILDER}")
        while True:
            print("Builder size [1]: ", end="", flush=True)
            with progress.suspend():
                answer = sys.stdin.readline()
            if not answer:
                raise ValueError("builder size selection ended; pass --builder-size to run without a prompt")
            choice = answer.strip()
            if choice in ("", "1"):
                selected = SMALL_BUILDER
                break
            if choice == "2":
                selected = FAST_BUILDER
                break
            print("Choose 1 or 2, or pass an Azure SKU with --builder-size.")
    if VM_SIZE.fullmatch(selected) is None:
        raise ValueError("builder size must be an Azure Standard_* VM SKU")
    print(f"Builder: {selected}")
    print(f"Cold Guix image time guide: {_build_time_estimate(selected)}. "
          "This excludes VM setup and signing; see docs/builder-sizing.md.")
    return selected


def _ensure_ssh_source(root: Path, name: str) -> None:
    """Check before SSH effects; an explicit environment override is intentional."""
    profile = load_azure_profile(name, root)
    if os.environ.get("HASHBOX_DEMO_SSH_SOURCE_CIDR"):
        return
    try:
        observed = current_ssh_source()
    except ConfigError as error:
        print(f"IP discovery unavailable: {error}.", file=sys.stderr)
        with progress.suspend():
            accepted = (sys.stdin.isatty() and
                        input(f"Continue with configured {profile.ssh_source_cidr}? [y/N] ").strip().lower()
                        in {"y", "yes"})
        if accepted:
            return
        raise ConfigError(f"{error}; use HASHBOX_DEMO_SSH_SOURCE_CIDR to select an "
                          "explicit SSH /32 if HTTPS and SSH use different routes") from error
    if observed == profile.ssh_source_cidr:
        return
    print(f"Configured SSH source {profile.ssh_source_cidr} differs from observed {observed}.")
    with progress.suspend():
        accepted = (sys.stdin.isatty() and
                    input("Sync the profile and owned Azure SSH rules? [y/N] ").strip().lower()
                    in {"y", "yes"})
    if not accepted:
        raise ConfigError(f"run 'hashbox access sync --profile {name}' before using SSH")
    access.sync(root, name, source=observed, yes=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashbox", description="Build and manage Secure Boot Azure CVM instances",
        epilog="Install: pipx install --editable .; prepare local files with ./bin/init-demo. See README.md.",
    )
    commands = parser.add_subparsers(dest="command")
    setup = commands.add_parser("setup", help="fill missing subscription and SSH source in the local profile")
    setup.add_argument("--profile", default="dev", help="profile name; default: dev")
    access_command = commands.add_parser("access", help="check and update owned Azure SSH ingress")
    access_commands = access_command.add_subparsers(dest="access_command", required=True)
    access_sync = access_commands.add_parser("sync", help="sync local SSH source and owned Azure NSG rules")
    access_sync.add_argument("--profile", default="dev", help="profile name; default: dev")
    access_sync.add_argument("--ssh-source", help="explicit IPv4 /32 when HTTPS and SSH use different routes")
    access_sync.add_argument("--yes", action="store_true", help="confirm the displayed changes without a prompt")
    regions = commands.add_parser("regions", help="find CVM quota across this subscription's Azure regions")
    regions.add_argument("--profile", required=True, help="NAME from .local/profiles/NAME.toml")
    regions.add_argument("--builder-size", type=_builder_size_argument,
                         help="Azure builder SKU for this quota scan; default: profile size")
    regions.add_argument("--json", action="store_true", help="include every scanned region as JSON")
    list_command = commands.add_parser("list", help="count CVMs in locally recorded HashBox groups")
    list_command.add_argument("--json", action="store_true")
    timings = commands.add_parser("timings", help="show recent local command and builder-stage durations")
    timings.add_argument("--limit", type=int, default=10, help="number of recent commands; default: 10")
    run = commands.add_parser(
        "run", help="create fresh groups and run the full builder-to-CVM path",
        description="Requires .local/profiles/NAME.toml and Azure CLI access to its subscription.",
    )
    run.add_argument("--profile", required=True, help="NAME from .local/profiles/NAME.toml")
    run.add_argument("--builder-size", type=_builder_size_argument,
                     help="Azure builder SKU; when omitted, ask for confirmation with D8ds_v5 as default")
    run.add_argument("--region", help="use a region reported ready by 'hashbox regions'; overrides profile location")
    run.add_argument("--group", help="CVM resource group name; default: hbx-demo-RUN_ID-cvm-rg")
    run.add_argument("--name", help="first instance name; default: hbx-demo-RUN_ID_PREFIX")
    run.add_argument("--delete-builder", action="store_true",
                     help="create a fresh builder and delete it after Blob verification, before Gallery publication")
    run.add_argument("--fresh-builder", action="store_true",
                     help="create a new retained builder instead of reusing a compatible one")
    run.add_argument("--builder-group",
                     help="reuse this deallocated HashBox builder group, including without old local run state")
    resume = commands.add_parser("resume", help="resume an interrupted run with exact resource readback")
    resume.add_argument("run_id")
    status = commands.add_parser("status", help="summarize saved run state and fresh Azure readback")
    status.add_argument("run_id")
    status.add_argument("--json", action="store_true", help="print the detailed machine-readable report")
    instance = commands.add_parser("instance", help="list, create or delete CVMs in one run-owned group")
    instance_commands = instance.add_subparsers(dest="instance_command")
    instance_list = instance_commands.add_parser("list", help="show current instances and count")
    instance_list.add_argument("run_id")
    instance_list.add_argument("--json", action="store_true")
    instance_create = instance_commands.add_parser("create", help="add one CVM from the saved Gallery version")
    instance_create.add_argument("run_id")
    instance_create.add_argument("--name", help="instance name; default: next hbx-demo-RUN_ID_PREFIX-N")
    instance_delete = instance_commands.add_parser("delete", help="delete one CVM, disk and network resources")
    instance_delete.add_argument("run_id")
    instance_delete.add_argument("name")
    group = commands.add_parser("group", help="manage this run's CVM resource group")
    group_commands = group.add_subparsers(dest="group_command")
    group_delete = group_commands.add_parser("delete", help="delete the whole CVM group and all its instances")
    group_delete.add_argument("run_id")
    cleanup = commands.add_parser("cleanup", help="delete only this run's tagged resource groups")
    cleanup.add_argument("run_id")
    attestor_command = commands.add_parser("attestor", help="manage the pinned source and inspect a guest collector")
    attestor_commands = attestor_command.add_subparsers(dest="attestor_command", required=True)
    attestor_commands.add_parser("check", help="compare the pinned commit with upstream main")
    attestor_commands.add_parser("upgrade", help="pin a verified upstream descendant; rebuild afterward")
    attestor_status = attestor_commands.add_parser("status", help="check a running CVM collector and save its OCI digest")
    attestor_status.add_argument("run_id")
    attestor_status.add_argument("--name", help="instance name; default: the first CVM")
    attestor_build = attestor_commands.add_parser(
        "build", help="build a linux/amd64 OCI archive from the pinned source"
    )
    attestor_build.add_argument("--fetch-only", action="store_true", help="verify source identity without Docker")
    measurement_command = commands.add_parser("measurements", help="export observations for reference enrollment")
    measurement_commands = measurement_command.add_subparsers(dest="measurements_command", required=True)
    measurement_export = measurement_commands.add_parser("export", help="collect a private, unappraised evidence bundle")
    measurement_export.add_argument("run_id")
    measurement_export.add_argument("--name", help="instance name; default: the first CVM")
    measurement_export.add_argument("--output", "--out", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None, *, project_root: Path | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = _parser()
    if not arguments or arguments == ["help"]:
        parser.print_help()
        return 0
    args = parser.parse_args(arguments)
    if args.command is None:
        parser.print_help()
        return 2
    try:
        root = repository_root(project_root or Path.cwd())
        with timing.command(root, args.command, run_id=getattr(args, "run_id", None)) as journal:
            if _cloud_progress(args):
                subcommand = getattr(args, f"{args.command}_command", None)
                label = ("Status read" if args.command == "status" else
                         f"HashBox {args.command}" + (f" {subcommand}" if subcommand else ""))
                with progress.Progress(label, show_activity=args.command != "status") as view:
                    result = _execute(args, root, parser, journal)
                    view.result(result)
            else:
                result = _execute(args, root, parser, journal)
            if result:
                journal.mark_failed()
            return result
    except (Exception, KeyboardInterrupt) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _cloud_progress(args: argparse.Namespace) -> bool:
    if args.command in {"setup", "timings"}:
        return False
    if args.command == "attestor" and args.attestor_command in {"check", "upgrade", "build"}:
        return False
    return True


def _execute(args: argparse.Namespace, root: Path, parser: argparse.ArgumentParser,
             journal: timing.Journal) -> int:
    if args.command == "setup":
        configure(root, args.profile)
    elif args.command == "access":
        access.sync(root, args.profile, source=args.ssh_source, yes=args.yes)
    elif args.command == "regions":
        report = demo.regions(root, args.profile, args.builder_size)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            shown = [row for row in report["regions"] if row["status"] != "cvm-sku-absent"]
            print(f"Scanned {report['scanned_regions']} regions; {len(shown)} advertise {report['cvm_size']}.")
            print(f"{'Region':<22} {'CVM free/need':<15} {'Builder free/need':<19} {'Total free/need':<17} Result")
            for row in shown:
                cvm = "-" if row.get("cvm_free") is None else f"{row['cvm_free']}/{row['cvm_cores']}"
                builder = ("-" if row.get("builder_free") is None or row.get("builder_cores") is None
                           else f"{row['builder_free']}/{row['builder_cores']}")
                total_need = max(row.get("cvm_cores") or 0, row.get("builder_cores") or 0)
                total = "-" if row.get("regional_free") is None else f"{row['regional_free']}/{total_need}"
                result = row["status"] + (f": {row['error']}" if row.get("error") else "")
                print(f"{row['region']:<22} {cvm:<15} {builder:<19} {total:<17} {result}")
            print(f"Ready: {sum(row['status'] == 'ready' for row in report['regions'])} regions.")
            print(f"Choose a ready region: hashbox run --profile {args.profile} --region REGION")
            print("Builder, staging Blob, Gallery and CVM use that region. Quota does not guarantee capacity.")
        if any(row["status"] == "read-error" for row in report["regions"]):
            print("Some region reads failed; the scan is incomplete.", file=sys.stderr)
            return 1
    elif args.command == "list":
        report = demo.list_runs(root)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"{'Run':<18} {'Region':<16} {'Instances':<10} {'CVM group':<44} Status")
            for row in report["runs"]:
                count = "?" if row["instance_count"] is None else str(row["instance_count"])
                print(f"{row['run_id']:<18} {row['region']:<16} {count:<10} "
                      f"{row['group']:<44} {row['group_status']}")
            print(f"Owned CVM groups: {sum(row['group_status'] == 'owned-present' for row in report['runs'])}; "
                  f"visible instances: {report['reachable_instance_count']}")
            if report["unreachable_run_count"]:
                print(f"{report['unreachable_run_count']} run(s) could not be read; total may be higher.")
    elif args.command == "timings":
        if not 1 <= args.limit <= 100:
            raise ValueError("timing limit must be between 1 and 100")
        rows = timing.summaries(root, limit=args.limit, exclude=journal.path)
        if not rows:
            print("No recorded commands yet.")
        else:
            print(f"{'Started (UTC)':<29} {'Command':<10} {'Run':<18} {'Builder':<19} "
                  f"{'Elapsed':<10} {'Image/VHD':<10} Status")
            for row in rows:
                elapsed = "-" if row["run_seconds"] is None else f"{row['run_seconds'] / 60:.1f}m"
                image = "-" if row["image_seconds"] is None else f"{row['image_seconds'] / 60:.1f}m"
                print(f"{row['started']:<29} {row['command']:<10} {row['run_id']:<18} "
                      f"{row['builder_size']:<19} {elapsed:<10} {image:<10} {row['status']}")
    elif args.command == "run":
        _ensure_ssh_source(root, args.profile)
        builder_size = _select_builder_size(args.builder_size)
        journal.start_run(builder_size=builder_size, region=args.region)
        demo.run(root, args.profile, args.region, args.group, args.name,
                 args.delete_builder, args.fresh_builder, args.builder_group,
                 builder_size=builder_size)
    elif args.command == "resume":
        record = state.load(root, args.run_id)
        _ensure_ssh_source(root, record["profile"])
        journal.start_run(builder_size=record.get("resources", {}).get("builder_size", "unknown"),
                          region=record.get("location"))
        demo.resume(root, args.run_id)
    elif args.command == "status":
        report = demo.status(root, args.run_id)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            from hashbox.cli.status_view import render
            print(render(report))
    elif args.command == "instance":
        if args.instance_command == "list":
            report = demo.list_instances(root, args.run_id)
            if args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print(f"Group: {report['group']} ({report['group_status']})")
                print(f"HashBox instances: {report['count']}")
                for row in report["instances"]:
                    print(f"  {row['name']:<30} {row['power'] or '-':<16} "
                          f"{row['address'] or '-':<16} {row['record_status']}")
                if report.get("foreign_vm_count"):
                    print(f"Other VMs in group: {report['foreign_vm_count']}")
        elif args.instance_command == "create":
            _ensure_ssh_source(root, state.load(root, args.run_id)["profile"])
            demo.create_instance(root, args.run_id, args.name)
        elif args.instance_command == "delete":
            demo.delete_instance(root, args.run_id, args.name)
        else:
            parser.print_help()
            return 2
    elif args.command == "group":
        if args.group_command == "delete":
            demo.delete_cvm_group(root, args.run_id)
        else:
            parser.print_help()
            return 2
    elif args.command == "cleanup":
        demo.cleanup(root, args.run_id)
    elif args.command == "measurements":
        _ensure_ssh_source(root, state.load(root, args.run_id)["profile"])
        print(json.dumps(measurements.export(root, args.run_id, args.output, args.name), sort_keys=True))
    elif args.command == "attestor":
        if args.attestor_command == "check":
            value = attestor.pin(root)
            print(f"Pinned Attestor {value['version']}: {value['commit']}")
            attestor.advise(root, operation="Attestor build")
        elif args.attestor_command == "upgrade":
            before = attestor.pin(root)
            after = attestor.upgrade(root)
            print(f"Attestor {after['version']}: {after['commit']}")
            if before['commit'] != after['commit']:
                print("Build the new OCI image with: hashbox attestor build")
                print("New image builds use the updated pin; existing Gallery images stay unchanged.")
        elif args.attestor_command == "status":
            _ensure_ssh_source(root, state.load(root, args.run_id)["profile"])
            print(json.dumps(demo.attestor_status(root, args.run_id, args.name), indent=2, sort_keys=True))
        elif args.attestor_command == "build":
            attestor.advise(root, operation="Attestor OCI build")
            print(json.dumps(attestor.build(root, fetch_only=args.fetch_only), indent=2, sort_keys=True))
    return 0

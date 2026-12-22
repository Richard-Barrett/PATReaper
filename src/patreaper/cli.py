"""CLI never prints provider responses, private key material, or database URLs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from patreaper.app_readiness import check_app, permission_plan
from patreaper.config import Settings
from patreaper.demo import initialize
from patreaper.domain import SafetyError, digest
from patreaper.engine import baseline_plan, scan, submit_baseline
from patreaper.go_live import check_go_live
from patreaper.github import Provider, provider_for
from patreaper.notifications import deliver
from patreaper.release import check_release
from patreaper.security import sign
from patreaper.store import Store
from patreaper.worker import run


def read(path: str) -> Any:
    return json.loads(Path(path).read_text())


def main() -> int:
    parser = argparse.ArgumentParser(prog="patreaper")
    parser.add_argument("--config")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo-init", help="Create a NEW offline lab directory with disposable keys")
    demo.add_argument("--directory", default=".local")
    for name in ("migrate", "status", "doctor", "notify", "target", "rotation-notify"):
        sub.add_parser(name)
    app_perms = sub.add_parser("app-permissions", help="Print least-privilege GitHub App permission plan")
    app_perms.add_argument("--token-types", choices=["classic", "fine_grained", "both"], default="classic")
    app_perms.add_argument("--enforcement", action="store_true")
    app_check = sub.add_parser("app-check", help="Validate GitHub App setup; optionally GET identity/installations")
    app_check.add_argument("--live", action="store_true", help="Send read-only GitHub App JWT requests")
    app_check.add_argument("--expect-enforcement", action="store_true")
    policy = sub.add_parser("policy-import")
    policy.add_argument("document")
    policy.add_argument("--signatures", required=True)
    signing = sub.add_parser("sign")
    signing.add_argument("document")
    signing.add_argument("--key-id", required=True)
    signing.add_argument("--private-key", required=True)
    signing.add_argument("--output", required=True)
    scanning = sub.add_parser("scan")
    scanning.add_argument("--enforce", action="store_true")
    worker = sub.add_parser("worker")
    worker.add_argument("--once", action="store_true")
    plan = sub.add_parser("baseline-plan")
    plan.add_argument("--requested-by", required=True)
    plan.add_argument("--ticket", required=True)
    plan.add_argument("--dependency-evidence", required=True)
    plan.add_argument("--output", required=True)
    baseline = sub.add_parser("baseline-submit")
    baseline.add_argument("document")
    baseline.add_argument("--signatures", required=True)
    baseline.add_argument("--confirm-environment", required=True)
    audit = sub.add_parser("audit-export")
    audit.add_argument("--output", required=True)
    release = sub.add_parser("check-release")
    release.add_argument("document")
    cyber = sub.add_parser("check-go-live")
    cyber.add_argument("document")
    pause = sub.add_parser("pause")
    pause.add_argument("--off", action="store_true")
    pause.add_argument("--subject", required=True)
    args = parser.parse_args()
    store: Store | None = None
    provider: Provider | None = None
    try:
        result: dict[str, Any]
        if args.command == "app-permissions":
            types = ("classic", "fine_grained") if args.token_types == "both" else (args.token_types,)
            result = permission_plan(types, args.enforcement)
        elif args.command == "demo-init":
            result = initialize(Path(args.directory))
        elif args.command == "sign":
            signed = sign(read(args.document), args.key_id, args.private_key)
            Path(args.output).write_text(json.dumps(signed, indent=2) + "\n")
            result = {"status": "signed", "digest": signed["digest"]}
        else:
            settings = Settings.load(args.config)
            if args.command == "app-check":
                result = check_app(settings, live=args.live, expect_enforcement=args.expect_enforcement)
                print(json.dumps(result, indent=2))
                return 0 if result["ready"] else 2
            if args.command == "target":
                print(json.dumps({"target": settings.target()}))
                return 0
            if args.command == "worker":
                return run(settings, args.once)
            if args.command == "check-go-live":
                problems = check_go_live(read(args.document), settings)
                print(json.dumps({"ready": not problems, "problems": problems}, indent=2))
                return 1 if problems else 0
            if args.command == "check-release":
                problems = check_release(read(args.document), settings)
                print(json.dumps({"ready": not problems, "problems": problems}, indent=2))
                return 1 if problems else 0
            store = Store(settings)
            if args.command == "migrate":
                store.migrate()
                result = {"status": "schema_current"}
            elif args.command == "status":
                result = store.status()
            elif args.command == "policy-import":
                result = {"digest": store.import_policy(read(args.document), read(args.signatures))}
            elif args.command == "notify":
                result = deliver(settings, store)
            elif args.command == "rotation-notify":
                result = {"notices_created": store.notify_rotation_deadlines()}
            elif args.command == "audit-export":
                store.export_jsonl(Path(args.output))
                result = {"status": "exported", "sha256": digest(store.audit_export())}
            elif args.command == "baseline-submit":
                job = submit_baseline(settings, store, read(args.document), read(args.signatures), args.confirm_environment)
                result = {"job_id": job, "status": "queued"}
            elif args.command == "pause":
                store.set_state("paused", not args.off, args.subject)
                result = {"paused": not args.off}
            else:
                provider = provider_for(settings)
                if args.command == "doctor":
                    inventory = provider.inventory()
                    result = {"status": "read_only_probe_complete", "mode": settings.mode,
                        "inventory_count": len(inventory), "target": settings.target(), "github_mutations": 0,
                        "effect": sorted({item.effect for item in inventory})}
                elif args.command == "baseline-plan":
                    document = baseline_plan(settings, store, provider, args.requested_by, args.ticket, args.dependency_evidence)
                    Path(args.output).write_text(json.dumps(document, indent=2) + "\n")
                    result = {"status": "plan_created", "digest": digest(document), "github_mutations": 0}
                else:
                    result = scan(settings, store, provider, args.enforce)
        print(json.dumps(result, indent=2))
        if result.get("status") in {"degraded", "verification_pending", "baseline_new_credentials_observed"} or result.get("failed", 0):
            return 2
        if args.command == "status" and not result.get("ready"):
            return 2
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        print(json.dumps({"error": code}))
        return 1
    finally:
        if provider is not None:
            provider.close()
        if store is not None:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())

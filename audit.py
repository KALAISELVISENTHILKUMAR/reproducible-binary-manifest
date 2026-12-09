"""Compare fictional build provenance. No tools or artifacts are executed."""
import argparse
from hashlib import sha256
from hmac import compare_digest
import json
from pathlib import Path
import re

SHA = re.compile("[a-f0-9]{64}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+.][a-zA-Z0-9.-]+)?")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}")
PATH = re.compile(r"(?:[a-zA-Z0-9_.-]+/)*[a-zA-Z0-9_.-]+")


def is_text(regex, value):
    return isinstance(value, str) and bool(regex.fullmatch(value))


def strict_object(entries):
    result = {}
    for key, value in entries:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def bounded(path, limit=262144):
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input too large")
    return data


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(data):
    return sha256(canonical(data)).hexdigest()


def read(path):
    return json.loads(bounded(path).decode("utf-8"), object_pairs_hook=strict_object)


def keys(value, fields, label):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError(f"invalid {label} fields")


def provenance(data):
    keys(data, ("schema", "component", "compiler", "config", "source_sha256",
                "generated", "artifact_sha256"), "manifest")
    if type(data["schema"]) is not int or data["schema"] != 1:
        raise ValueError("unknown schema")
    if not is_text(NAME, data["component"]):
        raise ValueError("invalid component")
    if not is_text(SHA, data["artifact_sha256"]):
        raise ValueError("invalid artifact SHA-256")
    out = {}
    gaps = []
    compiler = data["compiler"]
    keys(compiler, ("name", "version", "toolchain_sha256"), "compiler")
    if not is_text(NAME, compiler["name"]):
        raise ValueError("invalid compiler name")
    out["compiler.name"] = compiler["name"]
    out["compiler.version"] = compiler["version"]
    out["compiler.toolchain_sha256"] = compiler["toolchain_sha256"]
    out["source_sha256"] = data["source_sha256"]
    for field, pattern in (("compiler.version", VERSION), ("compiler.toolchain_sha256", SHA),
                           ("source_sha256", SHA)):
        if not is_text(pattern, out[field]):
            gaps.append(field)
    config = data["config"]
    keys(config, ("flags", "environment_sha256"), "config")
    flags = config["flags"]
    if flags is not None and (not isinstance(flags, list) or
                              any(not isinstance(flag, str) for flag in flags)):
        raise ValueError("flags must be an ordered string list or null")
    out["config.flags"] = flags
    if flags is None:
        gaps.append("config.flags")
    out["config.environment_sha256"] = config["environment_sha256"]
    if not is_text(SHA, config["environment_sha256"]):
        gaps.append("config.environment_sha256")
    generated = data["generated"]
    if not isinstance(generated, dict):
        raise ValueError("generated must be a mapping")
    for path, record in generated.items():
        if not is_text(PATH, path) or any(part in {".", ".."} for part in path.split("/")):
            raise ValueError("invalid generated file path")
        keys(record, ("generator_version", "sha256"), "generated file")
        for suffix, pattern in (("generator_version", VERSION), ("sha256", SHA)):
            field = f"generated/{path}:{suffix}"
            out[field] = record[suffix]
            if not is_text(pattern, record[suffix]):
                gaps.append(field)
    for field, value in out.items():
        if field != "config.flags" and value is not None and not isinstance(value, str):
            raise ValueError(f"{field} must be a string or null")
    return out, sorted(gaps)


def report(baseline, candidate, pin):
    old, old_gaps = provenance(baseline)
    new, new_gaps = provenance(candidate)
    baseline_digest = digest(baseline)
    if not is_text(SHA, pin) or not compare_digest(pin, baseline_digest):
        raise ValueError("baseline does not match trusted digest")
    if baseline["component"] != candidate["component"]:
        raise ValueError("baseline and candidate name different components")
    changes = []
    for field in sorted(old.keys() | new.keys()):
        if field not in old:
            changes.append({"field": field, "kind": "added", "candidate": new[field]})
        elif field not in new:
            changes.append({"field": field, "kind": "removed", "baseline": old[field]})
        elif old[field] != new[field]:
            changes.append({"field": field, "kind": "changed", "baseline": old[field], "candidate": new[field]})
    same_artifact = baseline["artifact_sha256"] == candidate["artifact_sha256"]
    if old_gaps or new_gaps:
        status = "insufficient-provenance"
        reason = "At least one required input is not pinned; reproducibility cannot be assessed."
    elif changes:
        status = "review-required"
        reason = ("Different declared inputs accompany the changed artifact; causation is unproven."
                  if not same_artifact else "Artifact hashes agree, but input lineage changed.")
    elif not same_artifact:
        status = "unexplained-drift"
        reason = "Declared pinned inputs agree, but the asserted artifact hashes differ."
    else:
        status = "consistent"
        reason = "Declared pinned inputs and asserted artifact hashes agree."
    return {"baseline_manifest_sha256": baseline_digest, "candidate_manifest_sha256": digest(candidate),
            "component": baseline["component"], "status": status, "reason": reason,
            "artifact_hashes_match": same_artifact, "baseline_unpinned": old_gaps,
            "candidate_unpinned": new_gaps, "changes": changes, "approved": status == "consistent"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pin_cmd = commands.add_parser("digest", help="show canonical digest for external pinning")
    pin_cmd.add_argument("manifest", type=Path)
    compare = commands.add_parser("compare")
    compare.add_argument("baseline", type=Path)
    compare.add_argument("candidate", type=Path)
    compare.add_argument("--pin", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "digest":
            manifest = read(args.manifest)
            provenance(manifest)
            print(digest(manifest))
            return 0
        result = report(read(args.baseline), read(args.candidate), bounded(args.pin, 128).decode("ascii").strip())
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0 if result["approved"] else 1
    except (ValueError, OSError, RecursionError) as exc:
        parser.exit(2, f"error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())

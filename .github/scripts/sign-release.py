#!/usr/bin/env python3
"""Build a release manifest and sign its checksums with the dedicated KMS key."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

REPOSITORY = "worldcoin/world-id-protocol"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?"
ALGORITHM = "ML_DSA_SHAKE_256"
MANIFEST = "release-manifest.json"
CHECKSUMS = "release-checksums.sha512"
SIGNATURE = CHECKSUMS + ".mldsa65.sig"
AUTOMATIC_SOURCES = {
    ".github/workflows/release-crates.yml": {"push", "workflow_dispatch"},
    ".github/workflows/release-circuit-artifacts.yml": {"workflow_dispatch"},
    ".github/workflows/build-docker.yml": {"push", "workflow_dispatch"},
    ".github/workflows/release-oprf-node.yml": {"push"},
}

CRATES = (
    "authenticator", "core", "flamingo", "issuer", "primitives", "proof", "registries", "rp",
)
SERVICES = ("gateway", "indexer", "oprf-node", "relay", "rp-sidecar")
CIRCUIT_FILES = (
    "OPRFQueryGraph.bin", "OPRFNullifierGraph.bin",
    "OPRFQuery.arks.zkey", "OPRFNullifier.arks.zkey",
)


PRODUCTS = ("circuit-artifacts", *(f"world-id-{name}" for name in (*CRATES, *SERVICES)))
RELEASE_TAG = re.compile(rf"({'|'.join(PRODUCTS)})-v({VERSION})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify-approval", "sign"))
    parser.add_argument("directory", type=Path, nargs="?", default=Path("signed"))
    args = parser.parse_args()
    if args.operation == "prepare":
        prepare(os.environ["RELEASE_TAG"], os.environ["GITHUB_SHA"], args.directory)
    elif args.operation == "verify-approval":
        verify_approval(
            args.directory, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"],
            os.environ["GITHUB_ACTOR_ID"], os.environ["GITHUB_ACTOR"], os.environ["RELEASE_SOURCE_RUN"],
        )
    else:
        sign(
            args.directory,
            os.environ["RELEASE_MANIFEST_SHA256"],
            os.environ["RELEASE_PQC_KEY_ARN"],
            os.environ["RELEASE_PQC_PUBLIC_KEY_SHA256"],
        )


def verify_approval(output, run_id, run_attempt, actor_id, actor, source_run):
    # GitHub's review history is scoped to the run ID across all attempts.
    if run_attempt != "1":
        raise ValueError("Dispatch a fresh Sign release run for a new independent approval")
    if not re.fullmatch(r"[1-9][0-9]*", run_id) or not re.fullmatch(r"[1-9][0-9]*", actor_id):
        raise ValueError("Invalid signing workflow identity")
    excluded_reviewers = {int(actor_id)}
    if source_run:
        match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", source_run)
        if not match:
            raise ValueError("Expected a numeric release run ID and attempt")
        origin, attempt = match.groups()
        release = json.loads(command("gh", "api", f"repos/{REPOSITORY}/actions/runs/{origin}/attempts/{attempt}"))
        workflow = release["path"].split("@", 1)[0]
        manifest = json.loads((output / MANIFEST).read_bytes())
        source_ref = (
            "main" if workflow in {".github/workflows/release-crates.yml", ".github/workflows/release-circuit-artifacts.yml"}
            else manifest["tag"]
        )
        if (
            release["id"] != int(origin) or release["run_attempt"] != int(attempt)
            or release["repository"]["full_name"] != REPOSITORY
            or release["head_repository"]["full_name"] != REPOSITORY
            or release["event"] not in AUTOMATIC_SOURCES.get(workflow, set())
            or release["head_sha"] != manifest["source_commit"] or release["head_branch"] != source_ref
        ):
            raise ValueError("Automatic signing source does not match the prepared release")
        excluded_reviewers.update((release["actor"]["id"], release["triggering_actor"]["id"]))
    elif actor.endswith("[bot]"):
        raise ValueError("Automated signing requires the originating release run")

    # GitHub's self-review check sees the bot that dispatched an automatic run.
    # Check the originating run's actors as well before obtaining signing credentials.
    approvals = json.loads(command("gh", "api", f"repos/{REPOSITORY}/actions/runs/{run_id}/approvals"))
    reviewers = {
        approval["user"]["id"] for approval in approvals
        if approval["state"] == "approved"
        and any(env["name"] == "release-signing" for env in approval["environments"])
    }
    if not reviewers.difference(excluded_reviewers):
        raise ValueError("Release signing requires approval from an independent release-signing reviewer")


def prepare(tag, approved_commit, output):
    if len(tag) > 128 or not valid_tag(tag):
        raise ValueError("Unsupported release tag")
    if not re.fullmatch(r"[0-9a-f]{40}", approved_commit):
        raise ValueError("Expected the signing workflow's main commit")
    ref = f"refs/tags/{tag}"
    # Resolve the current remote tag, even if a mutable tag moved after checkout.
    command("git", "fetch", "--no-tags", "origin", f"+{ref}:{ref}", timeout=120)
    source = command("git", "rev-parse", "--verify", f"{ref}^{{commit}}").decode().strip()
    command("git", "merge-base", "--is-ancestor", source, approved_commit)
    manifest = {
        "schema": 1,
        "repository": REPOSITORY,
        "tag": tag,
        "source_commit": source,
        "subjects": release_subjects(tag, source),
    }
    output.mkdir()
    contents = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    (output / MANIFEST).write_bytes(contents)
    (output / CHECKSUMS).write_text(f"{hashlib.sha512(contents).hexdigest()}  {MANIFEST}\n")


def sign(output, expected_manifest_sha256, key_arn, expected_fingerprint):
    manifest = (output / MANIFEST).read_bytes()
    if hashlib.sha256(manifest).hexdigest() != expected_manifest_sha256:
        raise ValueError("Release manifest does not match the digest shown for approval")
    checksums = output / CHECKSUMS
    digest = hashlib.sha512(manifest).hexdigest()
    if checksums.read_bytes() != f"{digest}  {MANIFEST}\n".encode("ascii"):
        raise ValueError("Release manifest checksums do not match")

    key = re.fullmatch(r"arn:aws:kms:([a-z0-9-]+):[0-9]{12}:key/[0-9a-f-]{36}", key_arn)
    if not key or not re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint):
        raise ValueError("An immutable AWS KMS key ARN and SHA-256 public-key fingerprint are required")
    kms = (
        "aws", "kms", "--region", key[1], "--output", "json", "--no-cli-pager",
        "--cli-connect-timeout", "5", "--cli-read-timeout", "15",
    )
    public = json.loads(command(*kms, "get-public-key", "--key-id", key_arn))
    spki = base64.b64decode(public["PublicKey"], validate=True)
    if (
        public["KeyId"] != key_arn or public["KeySpec"] != "ML_DSA_65"
        or public["KeyUsage"] != "SIGN_VERIFY" or public["SigningAlgorithms"] != [ALGORITHM]
        or hashlib.sha256(spki).hexdigest() != expected_fingerprint
    ):
        raise ValueError("KMS returned an unexpected key, usage, algorithm or public-key fingerprint")

    args = (
        "--key-id", key_arn, "--signing-algorithm", ALGORITHM, "--message-type", "RAW",
        "--message", f"fileb://{checksums}",
    )
    result = json.loads(command(*kms, "sign", *args))
    signature = base64.b64decode(result["Signature"], validate=True)
    if result["KeyId"] != key_arn or result["SigningAlgorithm"] != ALGORITHM or len(signature) != 3309:
        raise ValueError("KMS returned an invalid ML-DSA-65 signature")
    signature_path = output / SIGNATURE
    signature_path.write_bytes(signature)
    verified = json.loads(command(*kms, "verify", *args, "--signature", f"fileb://{signature_path}"))
    if verified["KeyId"] != key_arn or verified["SigningAlgorithm"] != ALGORITHM or verified["SignatureValid"] is not True:
        raise ValueError("KMS could not verify the ML-DSA signature")
    (output / "release-mldsa65.der").write_bytes(spki)


def valid_tag(tag):
    return RELEASE_TAG.fullmatch(tag) is not None


def release_subjects(tag, commit):
    name, version = RELEASE_TAG.fullmatch(tag).groups()
    if name in {f"world-id-{service}" for service in SERVICES}:
        if name == "world-id-oprf-node":
            release_record(tag)
        return [image_subject(f"ghcr.io/{REPOSITORY}/{name}", f"v{version}", commit, "build-docker.yml")]

    release = release_record(tag)
    if name == "circuit-artifacts":
        assets = {asset["name"]: asset for asset in release["assets"]}
        subjects = []
        for filename in CIRCUIT_FILES:
            # Fetch the reviewed blob by tag, then confirm the release serves those exact bytes.
            contents = command("git", "cat-file", "blob", f"{commit}:circom/{filename}", timeout=120)
            digest = hashlib.sha256(contents).hexdigest()
            if assets[filename]["digest"] != f"sha256:{digest}":
                raise ValueError(f"GitHub asset digest does not match the reviewed blob: {filename}")
            subjects.append({"type": "github-release-asset", "name": filename, "sha256": digest})
        return subjects

    # Crates.io's index records the SHA-256 of the exact published .crate file.
    index = command(
        "curl", "--fail", "--silent", "--show-error", "--max-time", "25", "--max-filesize", "5000000",
        f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}",
    )
    records = [json.loads(row) for row in index.splitlines()]
    selected = [record for record in records if record["name"] == name and record["vers"] == version]
    if len(selected) != 1 or selected[0]["yanked"] or not re.fullmatch(r"[0-9a-f]{64}", selected[0]["cksum"]):
        raise ValueError(f"No valid crates.io checksum for {name} {version}")
    return [{"type": "crates.io", "name": name, "version": version, "sha256": selected[0]["cksum"]}]


def image_subject(image, version, commit, workflow):
    digest = command("oras", "resolve", f"{image}:{version}").decode().strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("OCI registry returned an invalid image digest")
    reference = f"{image}@{digest}"
    command(
        "gh", "attestation", "verify", f"oci://{reference}",
        "--repo", REPOSITORY, "--signer-workflow", f"{REPOSITORY}/.github/workflows/{workflow}",
        "--source-digest", commit, "--format", "json",
        timeout=120,
    )
    return {"type": "oci-image", "reference": reference}


def release_record(tag):
    release = json.loads(command("gh", "api", f"repos/{REPOSITORY}/releases/tags/{tag}"))
    if release["tag_name"] != tag or release["draft"]:
        raise ValueError(f"{tag} is not a published GitHub release")
    return release


def command(*args, timeout=60):
    return subprocess.check_output(args, timeout=timeout)


if __name__ == "__main__":
    main()

# Reproducible Binary Manifest

A build can produce different bytes after an intended input change or despite apparently identical inputs. This provenance gate distinguishes those cases using declared build lineage. The batch tool compares manifests; the Linux stream can also verify submitted source bytes against the candidate manifest.

## Run

Use Python 3.10+ from the repo root. No packages, executables, or network are required.

```sh
python3 audit.py compare baseline.json baseline.json --pin demo-pin.sha256
python3 audit.py compare baseline.json review-required.json --pin demo-pin.sha256
python3 audit.py compare baseline.json unexplained.json --pin demo-pin.sha256
python3 -m unittest -v
```

The first demo exits 0 (inputs and artifact hash consistent). The second exits 1 (generator version and generated content changed, so the new build requires review). The third exits 1 (artifact hash changed with no stated input change). Missing pins on required fields also block the gate with exit 1. Invalid input or a wrong trusted baseline digest gives exit 2. This demo does not approve an input change; obtain independent review and issue a new trusted baseline digest if appropriate.

## Design

The CLI validates the manifest schema, authenticates the baseline against the supplied digest in the sense of content identity, audits exactly specified compiler/version/toolchain, ordered flags, environment configuration hash, source hash, and generated-file versions and hashes, then emits a field-level lineage diff and an explanation. The generated-file inventory is keyed by relative logical path; files are not opened. Compiler and generator versions must look fully specified (e.g., 12.3.0); aliases such as latest are unpinned. Identical output does not hide changed inputs.

A reviewer can compute a manifest digest with `python3 audit.py digest baseline.json`. The digest covers canonical compact JSON, sorted keys, ASCII escapes and ordered arrays. Store the digest separately in trusted storage. The bundled pin is for demonstration; if the manifest and pin are supplied by the same untrusted source, it proves nothing.

## Limits

This compares declared inputs and artifact SHA-256 claims. It does not verify certificate signatures, load binaries, execute tools, compile code, attest origin, or determine the root cause of artifact differences. Even with identical pinned input declarations, an omitted dependency, environment setting or timestamp could change build output. A declared input difference is context, not proof it caused the artifact difference. All example names and SHA-256 labels are fictional.

AI-assisted portfolio reference with local CLI integration tests and synthetic data.

## Local CI intake

Keep an approved manifest as `inbox/baseline.json` and its canonical digest in the parent directory as `trusted-baseline.sha256`, managed separately from the inbox by the CI runner. Put a candidate manifest and the candidate's actual trusted source file in the inbox. For this mode `source_sha256` refers to exactly that file (for many files, provide one deterministically generated archive). Start `python3 stream.py --inbox inbox` on Linux, then send `{"manifest":"candidate.json","source":"version.c"}` plus a newline. Real bytes must match the declared source hash; comparison results distinguish approval, explicit change and unexplained drift. The baseline is fixed for the lifetime of the process. The source hash verifies bytes, not compiler/toolchain/build execution. Discuss why accepting the candidate's hash without reading its bytes would miss stale provenance.

Each JSON line receives one flushed reply before EOF. `accepted: true` means a valid request and report, not necessarily a passing decision. Malformed requests return `accepted: false` without killing the process. Only bounded JSON events and flat regular filenames in the trusted Linux inbox are allowed; symlink endpoints are rejected. This local tool is not a funded/deployed service and does not run external tools or access the network. The original batch interface is unchanged.


## Hosted checks

[Verified GitHub Actions run #50228598549](https://github.com/KALAISELVISENTHILKUMAR/reproducible-binary-manifest/actions/runs/50228598549) ran the test suite and checked the CLI on pinned repository fixtures. The batch comparison returned `consistent` (0), `review-required` (1), and `unexplained-drift` (1). The live Linux stream verified matching source bytes, rejected a changed source against its old hash, then requested review when the submitted manifest declared the new hash, all before EOF.

The workflow runs on relevant pushes to trusted `main` or by manual dispatch on `main`, with read-only permissions, SHA-pinned checkout, and no persisted checkout credentials. It runs against repository fixtures, not external inputs, and is not an always-on service. No binary is built, opened, or executed; the compared artifact digests are manifest claims, not verified artifact bytes.

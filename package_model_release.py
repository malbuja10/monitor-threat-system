#!/usr/bin/env python3
"""Build a signed Amenazas_V2 model release bundle for GitHub Releases."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODEL_DIR = ROOT / "analyzer" / "modelos"
THREAT_CONFIG = ROOT / "analyzer" / "threat_config_v2.json"
CLASSES = [
    "motosierra", "motocicleta", "perro", "disparo_explosivo",
    "hacha_machete", "pirotecnia", "voz_humana", "vehiculo_motorizado",
    "herramienta_maquinaria", "aeronave", "animales_domesticos", "musica",
    "fondo_natural",
]
REQUIRED_MODELS = {
    "mn10_as_mAP_471.pt", "v7_sed_edge_best.pt", "v8_lowband_zoom_best.pt",
    "stage2_bark_cnn_best.pt", "edge_head_v9_1_real_da_int8.onnx",
    "stage2_moto_6way_int8.onnx", "stage2_6way_norm_and_protos.npz",
    "stage2_moto_refiner_int8.onnx", "norm_and_config_amenazas_v2.npz",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_id", help="GitHub Release tag, e.g. amenazas-v2-2026.12.29")
    parser.add_argument("model_version", help="Human-readable model version, e.g. 2.0.0")
    parser.add_argument("--private-key", type=Path, required=True,
                        help="Path to the Ed25519 PEM private key (kept out of the bundle)")
    parser.add_argument("--bark-mult", type=float, default=1.6)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist" / "model-releases",
                        help="Directory where model-release.tar.gz will be written")
    parser.add_argument("--model-id", default="Amenazas_V2")
    args = parser.parse_args()

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", args.release_id):
        parser.error("release_id must be 1-80 safe characters: letters, digits, dot, underscore, hyphen")
    if not args.model_version.strip():
        parser.error("model_version cannot be empty")
    if args.bark_mult <= 0:
        parser.error("--bark-mult must be greater than zero")

    private_key = args.private_key.expanduser().resolve()
    if not private_key.is_file():
        parser.error(f"private key not found: {private_key}")
    if not MODEL_DIR.is_dir() or not THREAT_CONFIG.is_file():
        parser.error("expected analyzer/modelos/ and analyzer/threat_config_v2.json in this project")

    source_files = sorted(path for path in MODEL_DIR.rglob("*") if path.is_file())
    present_names = {path.name for path in source_files}
    missing = sorted(REQUIRED_MODELS - present_names)
    if missing:
        parser.error("required model files are missing: " + ", ".join(missing))
    if any(path.is_symlink() for path in source_files) or THREAT_CONFIG.is_symlink():
        parser.error("symlinked model/config files are not allowed in a release")

    try:
        config = json.loads(THREAT_CONFIG.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        parser.error(f"cannot read threat config JSON: {error}")
    if not isinstance(config, dict) or not isinstance(config.get("threats"), dict):
        parser.error("threat_config_v2.json must contain a 'threats' object")
    for label, rule in config["threats"].items():
        if label not in CLASSES or not isinstance(rule, dict):
            parser.error(f"invalid threat rule for class: {label}")
        threshold, streak = rule.get("threshold"), rule.get("min_streak")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
            parser.error(f"invalid threshold for {label}; expected a number from 0 to 1")
        if isinstance(streak, bool) or not isinstance(streak, int) or streak < 1:
            parser.error(f"invalid min_streak for {label}; expected an integer >= 1")

    args.output_dir = args.output_dir.expanduser().resolve()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    archive_path = args.output_dir / "model-release.tar.gz"
    if archive_path.exists():
        parser.error(f"output already exists: {archive_path}; move it aside or choose another --output-dir")

    with tempfile.TemporaryDirectory(prefix="amenazas-model-release-") as temp_name:
        staging = Path(temp_name) / "bundle"
        (staging / "modelos").mkdir(parents=True)
        for source in source_files:
            relative = source.relative_to(MODEL_DIR)
            destination = staging / "modelos" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        shutil.copy2(THREAT_CONFIG, staging / "threat_config_v2.json")

        manifest_files = {
            path.relative_to(staging).as_posix(): sha256(path)
            for path in sorted(staging.rglob("*")) if path.is_file()
        }
        manifest = {
            "schema_version": 1,
            "release_id": args.release_id,
            "model_id": args.model_id,
            "model_version": args.model_version,
            "architecture": "amenazas_v2_cpu",
            "classes": CLASSES,
            "bark_mult": args.bark_mult,
            "files": manifest_files,
        }
        manifest_path = staging / "release.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        signature_path = staging / "release.json.sig"
        try:
            public_key = Path(temp_name) / "release-public.pem"
            subprocess.run(
                ["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)],
                check=True, stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(private_key), "-rawin",
                 "-in", str(manifest_path), "-out", str(signature_path)],
                check=True,
            )
            subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
                 "-rawin", "-in", str(manifest_path), "-sigfile", str(signature_path)],
                check=True, stdout=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            parser.error("openssl is required but was not found on PATH")
        except subprocess.CalledProcessError as error:
            parser.error(f"OpenSSL signing/verification failed (exit {error.returncode})")

        with tarfile.open(archive_path, "w:gz") as archive:
            for name in ("release.json", "release.json.sig", "threat_config_v2.json", "modelos"):
                archive.add(staging / name, arcname=name, recursive=True)

    print(f"Created: {archive_path}")
    print(f"Release ID: {args.release_id}")
    print(f"Model files: {len(source_files)}")
    print(f"Bundle size: {archive_path.stat().st_size:,} bytes")
    print("Upload this file as model-release.tar.gz to a GitHub Release whose tag matches the release ID.")
    print("The private key was not copied into the bundle.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

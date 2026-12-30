"""Validate an Amenazas_V2 signed model release."""
import hashlib
import json
import math
import re
import sys
from pathlib import Path, PurePosixPath

import numpy as np
import main_gpu as runtime

ARCHITECTURE = "amenazas_v2_cpu"
REQUIRED = {
    "mn10_as_mAP_471.pt", "v7_sed_edge_best.pt", "v8_lowband_zoom_best.pt",
    "stage2_bark_cnn_best.pt", "edge_head_v9_1_real_da_int8.onnx",
    "stage2_moto_6way_int8.onnx", "stage2_6way_norm_and_protos.npz",
    "stage2_moto_refiner_int8.onnx", "norm_and_config_amenazas_v2.npz",
}


def validate(manifest_path, expected_release_id=None):
    manifest_file = Path(manifest_path).resolve()
    root = manifest_file.parent
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    release_id = str(manifest.get("release_id", ""))
    if manifest.get("schema_version") != 1:
        raise ValueError("Unsupported manifest schema_version")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", release_id):
        raise ValueError("Invalid release_id")
    if expected_release_id and release_id != expected_release_id:
        raise ValueError("Release ID mismatch")
    if manifest.get("architecture") != ARCHITECTURE:
        raise ValueError("Unsupported model architecture")
    if not manifest.get("model_id") or not manifest.get("model_version"):
        raise ValueError("model_id and model_version are required")
    if manifest.get("classes") != runtime.ALL13_NAMES:
        raise ValueError("Manifest classes do not match Amenazas_V2 order")

    files = manifest.get("files")
    if not isinstance(files, dict):
        raise ValueError("Manifest files must map paths to SHA-256 hashes")
    actual = {
        f.relative_to(root).as_posix()
        for f in root.rglob("*")
        if f.is_file() and f.name not in {"release.json", "release.json.sig"}
    }
    if actual != set(files):
        raise ValueError("Manifest must hash every model/config file")
    required = {f"modelos/{name}" for name in REQUIRED} | {"threat_config_v2.json"}
    if not required.issubset(files):
        raise ValueError("Release is missing required Amenazas_V2 files")

    for relative, expected in files.items():
        path = PurePosixPath(relative)
        if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
            raise ValueError(f"Unsafe manifest path: {relative}")
        artifact = root.joinpath(*path.parts)
        if artifact.is_symlink() or not artifact.resolve().is_relative_to(root) or not artifact.is_file() or artifact.stat().st_size == 0:
            raise ValueError(f"Missing or empty model file: {relative}")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", str(expected)):
            raise ValueError(f"Invalid SHA-256: {relative}")
        hasher = hashlib.sha256()
        with artifact.open("rb") as model_file:
            for chunk in iter(lambda: model_file.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        if digest.lower() != str(expected).lower():
            raise ValueError(f"SHA-256 mismatch: {relative}")

    cfg = json.loads((root/"threat_config_v2.json").read_text(encoding="utf-8"))
    threats = cfg.get("threats") if isinstance(cfg, dict) else None
    if not isinstance(threats, dict):
        raise ValueError("Threat config must contain a threats mapping")
    for label, rule in threats.items():
        if label not in runtime.ALL13_NAMES or not isinstance(rule, dict):
            raise ValueError(f"Invalid threat rule: {label}")
        threshold, streak = rule.get("threshold"), rule.get("min_streak")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
            raise ValueError(f"Invalid threshold: {label}")
        if isinstance(streak, bool) or not isinstance(streak, int) or streak < 1:
            raise ValueError(f"Invalid min_streak: {label}")

    bark_mult = manifest.get("bark_mult", 1.6)
    if isinstance(bark_mult, bool) or not isinstance(bark_mult, (int, float)) or not math.isfinite(bark_mult) or bark_mult <= 0:
        raise ValueError("bark_mult must be a positive finite number")
    runtime.init_worker(str(root/"modelos"), float(bark_mult))
    if runtime.tf_model_worker is None or runtime.worker_models is None:
        raise RuntimeError("Amenazas_V2 initialization failed")
    result = runtime.analizar_audio(
        "model-release-validation", runtime.tf_model_worker,
        audio_waveform=np.zeros(runtime.N_SAMPLES, dtype=np.float32),
        audio_sr=runtime.SR,
    )
    if not hasattr(result, "columns") or not set(runtime.ALL13_NAMES).issubset(result.columns):
        raise RuntimeError("Synthetic inference returned invalid columns")
    values = result[runtime.ALL13_NAMES].to_numpy(dtype=np.float64)
    if values.shape[0] != 1 or not np.isfinite(values).all():
        raise RuntimeError("Synthetic inference returned invalid probabilities")
    print(json.dumps({"state":"validated","release_id":release_id,"architecture":ARCHITECTURE,"classes":runtime.ALL13_NAMES}))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("Usage: validate_model_bundle.py /path/to/release.json [expected_release_id]")
    validate(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else None)

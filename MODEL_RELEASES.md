# Signed Amenazas_V2 model releases

The analyzer now runs the CPU-only Amenazas_V2 model in live microphone mode.
The monitor service remains responsible for FIFO ingestion, database records,
evidence retention, API synchronization, and telemetry. The analyzer and
monitor share /var/lib/threat_system for the FIFO and /var/log/threat_evidence
for WAV evidence.

## Release contents

Publish a GitHub Release with an asset named model-release.tar.gz. Its
top-level contents are:

- release.json
- release.json.sig
- threat_config_v2.json
- modelos/ containing all Amenazas_V2 model files

The manifest uses schema version 1 and architecture amenazas_v2_cpu. It
includes the release ID, model ID/version, the ordered 13 class names used by
main_gpu.py, an optional bark_mult value (default 1.6), and SHA-256 hashes
for every file under modelos/ and threat_config_v2.json. The signature is
an Ed25519 signature over the exact bytes of release.json.

The analyzer image contains the Perch2 extractor and its cache. Model bundles
therefore contain the Amenazas_V2 classifier assets and threat rules, not a
second copy of Perch2.

## Signing key setup

Generate the Ed25519 key pair on a trusted release workstation:

    openssl genpkey -algorithm ED25519 -out model-release-private.pem
    openssl pkey -in model-release-private.pem -pubout -out model-release-public.pem

Keep the private key secret. Install only the public key on each Pi:

    sudo install -D -m 0644 model-release-public.pem /etc/threat_system/model-release-public.pem

Before enabling model updates, initialize the release directory and start the
Compose application once:

    sudo bash model_release.sh init
    sudo docker compose up -d --build

Then install the host updater and recovery services:

    sudo bash model_release.sh install-services

The host updater downloads releases resumably, verifies the signature and
hashes, validates the threat configuration and performs synthetic inference
with the candidate Amenazas_V2 files before switching current. The analyzer
is recreated with the new modelos/ and threat_config_v2.json mounts. The
previous release remains available for rollback.

## Publishing an update

1. Put the complete modelos/ directory and threat_config_v2.json in the
   release bundle.
2. Create release.json with architecture amenazas_v2_cpu, the exact
   ALL13_NAMES class order, model metadata, and hashes for every bundled
   model/configuration file.
3. Sign the exact manifest bytes:

       openssl pkeyutl -sign -inkey model-release-private.pem -rawin -in release.json -out release.json.sig

4. Create model-release.tar.gz from release.json, release.json.sig,
   threat_config_v2.json, and modelos/, then attach it to a stable GitHub
   Release whose tag matches release_id.

Use the existing commands to inspect or roll back:

    sudo bash model_release.sh status
    sudo bash model_release.sh rollback

Model bundles update model files and thresholds. The software image updater
continues to update the analyzer and monitor containers separately.


## Rollback and recovery

Activation is accepted only when the analyzer emits its Monitor activo startup
marker, remains running, and has no detected startup error during the health
window. The host watchdog can roll back a failing model; boot recovery checks
an interrupted activation and restores the prior release when needed.

Inspect updater and recovery logs with:

    sudo journalctl -u threat-model-update.service
    sudo journalctl -u threat-model-recovery.service

Do not manually delete the active or previous release directories. The updater
keeps those releases for rollback and refuses staging when free space is low.
A successful synthetic inference and startup check do not prove field accuracy;
test new releases on the Raspberry Pi 5 for microphone input, memory, disk,
temperature, power use, and sustained inference.

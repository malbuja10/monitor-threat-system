import os
# --- OPTIMIZACIÓN: DESACTIVAR XLA PARA EVITAR EL CRASH DE TENSORFLOW ---
os.environ['TF_XLA_FLAGS'] = '--tf_xla_enable_xla_devices=false'
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
os.environ['CUDA_VISIBLE_DEVICES'] = ''  # CPU-only, set before importing ML frameworks.

# IMPORTANTE: importar bioacoustics_model_zoo antes que torch/tf/onnxruntime
# para evitar conflictos de inicialización de librerías C++ compartidas.
import bioacoustics_model_zoo as bmz
import tensorflow as tf
import torch
import torch.nn as nn
import torch.nn.functional as F
import torchaudio
import onnxruntime as ort

import copy
import gc
import json
import math
import multiprocessing
import re
import shutil
import sys
import time
import uuid
import warnings
from datetime import datetime
from pathlib import Path

import librosa
import numpy as np
import pandas as pd
from scipy.signal import butter, resample_poly, sosfilt
from tqdm import tqdm

warnings.filterwarnings("ignore")

# Asegurar que el paquete local `efficientat` es importable sin acceso a internet
APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))
if str(APP_DIR / "efficientat") not in sys.path:
    sys.path.insert(0, str(APP_DIR / "efficientat"))

# --- CONSTANTES EXACTAS DE AMENAZAS_V2 ---
SR = 32000
N_SAMPLES = 160000
WINDOW_SEC = 5.0
HOP_SEC = 5.0  # Sin overlap (esquema TinamusDockerizado)
REALTIME_DETECTION_INTERVAL_SEC = 4.0
REALTIME_THREAT_CONFIG = Path(os.getenv("THREAT_CONFIG_PATH", str(APP_DIR / "threat_config_v2.json")))
REALTIME_EVIDENCE_DIR = Path(os.getenv("EVIDENCE_DIR", "/var/log/threat_evidence"))
REALTIME_PIPE_PATH = Path(os.getenv("FIFO_PIPE_PATH", "/var/lib/threat_system/pipe_monitor"))
REALTIME_MIN_EVIDENCE_FREE_BYTES = int(os.getenv("MIN_EVIDENCE_FREE_MB", "256")) * 1024 * 1024
REALTIME_MIN_AUDIO_RMS = float(os.getenv("MIN_AUDIO_RMS", "0.00001"))

ALL13_NAMES = [
    "motosierra",
    "motocicleta",
    "perro",
    "disparo_explosivo",
    "hacha_machete",
    "pirotecnia",
    "voz_humana",
    "vehiculo_motorizado",
    "herramienta_maquinaria",
    "aeronave",
    "animales_domesticos",
    "musica",
    "fondo_natural",
]

OP18_NAMES = [
    "motosierra", "motoguadania", "pulidora_sierra", "herramienta_impacto",
    "hacha_machete", "motocicleta", "vehiculo_ligero", "motor_pesado_diesel",
    "bocina_alarma_sirena", "avion_avioneta", "helicoptero_dron",
    "disparo_explosivo", "pirotecnia", "voz_humana", "musica",
    "perro", "ganado_mamifero", "aves_corral",
]
NAMES19 = OP18_NAMES + ["fondo_natural"]
I19 = {name: i for i, name in enumerate(NAMES19)}

GROUPS_13 = [
    ("motosierra",             ["motosierra"]),
    ("motocicleta",            ["motocicleta"]),
    ("perro",                  ["perro"]),
    ("disparo_explosivo",      ["disparo_explosivo"]),
    ("hacha_machete",          ["hacha_machete"]),
    ("pirotecnia",             ["pirotecnia"]),
    ("voz_humana",             ["voz_humana"]),
    ("vehiculo_motorizado",    ["vehiculo_ligero", "motor_pesado_diesel", "bocina_alarma_sirena"]),
    ("herramienta_maquinaria", ["pulidora_sierra", "motoguadania", "herramienta_impacto"]),
    ("aeronave",               ["avion_avioneta", "helicoptero_dron"]),
    ("animales_domesticos",    ["aves_corral", "ganado_mamifero"]),
    ("musica",                 ["musica"]),
    ("fondo_natural",          ["fondo_natural"]),
]
GROUP19_IDXS = [[I19[m] for m in members] for _, members in GROUPS_13]

CLS5_M = [1, 7, 9, 10, 2]
OTHER_M = [i for i in range(13) if i not in CLS5_M]
CLS4_P = [2, 12, 7, 10]
OTHER_B = [i for i in range(13) if i not in CLS4_P]

_SOS_BP_MOTOR = butter(4, [80.0 / 16000.0, 3500.0 / 16000.0], btype="band", output="sos")
_HANN_1024 = np.hanning(1024).astype(np.float32)
_FREQS_1024 = np.fft.rfftfreq(1024, d=1.0 / SR)

# --- VARIABLES GLOBALES DEL WORKER ---
tf_model_worker = None
worker_models = None
total_worker_audios = 0


# ===================================================================
#  0. CARGA ROBUSTA DE AUDIO (Exacta de TinamusDockerizado)
# ===================================================================
def load_audio_robust(path):
    if not os.path.exists(path):
        if path.startswith("/media/data01/smbshared/conservacion/GRABACIONES/"):
            alt_path = path.replace(
                "/media/data01/smbshared/conservacion/GRABACIONES/",
                "/media/data03/MONITOREO/GRABACIONES/",
            )
            if os.path.exists(alt_path):
                path = alt_path

    try:
        waveform, sr = torchaudio.load(path)
    except Exception:
        import soundfile as sf
        data, sr = sf.read(path, dtype='float32')
        waveform = torch.from_numpy(data)
        if waveform.ndim == 1:
            waveform = waveform.unsqueeze(0)
        else:
            waveform = waveform.T

    if waveform.numel() == 0:
        raise RuntimeError("El archivo WAV no contiene muestras de audio (0 samples, archivo vacío o corrupto)")

    return waveform, sr


# ===================================================================
#  1. UTILIDADES MATEMÁTICAS Y DSP (Idénticas al entrenamiento)
# ===================================================================
def l2n(x: np.ndarray) -> np.ndarray:
    return (x / (np.linalg.norm(x, axis=1, keepdims=True) + 1e-8)).astype(np.float32)


def sig_np(x: np.ndarray) -> np.ndarray:
    x = np.clip(x, -30.0, 30.0)
    return (1.0 / (1.0 + np.exp(-x))).astype(np.float32)


def softmax_np(z: np.ndarray) -> np.ndarray:
    e = np.exp(z - z.max(axis=1, keepdims=True))
    return (e / (e.sum(axis=1, keepdims=True) + 1e-12)).astype(np.float32)


def collapse_probs_19_to_13(p19: np.ndarray) -> np.ndarray:
    p13 = np.zeros((len(p19), 13), dtype=np.float32)
    for g_i, idxs in enumerate(GROUP19_IDXS):
        p13[:, g_i] = p19[:, idxs].sum(axis=1)
    return p13


def compute_dsp_16_array(x: np.ndarray) -> np.ndarray:
    """Calcula 16 descriptores temporales/espectrales ligeros en NumPy (32 kHz, 5.0 s)."""
    if len(x) < N_SAMPLES:
        x = np.pad(x, (0, N_SAMPLES - len(x)))
    else:
        x = x[:N_SAMPLES]

    frames = x.reshape(50, 3200)
    rms_f = np.sqrt(np.mean(frames * frames, axis=1) + 1e-12)
    rms_mean = float(np.mean(rms_f))
    rms_std = float(np.std(rms_f))
    rms_med = float(np.median(rms_f)) + 1e-8
    rms_max = float(np.max(rms_f))

    log_rms_mean = float(np.log10(rms_mean + 1e-8))
    rms_cv = rms_std / (rms_mean + 1e-8)
    rms_max_over_med = float(np.log1p(rms_max / rms_med))
    crest_factor = float(np.log1p((np.max(np.abs(x)) + 1e-8) / (rms_mean + 1e-8)))

    frames_50 = x.reshape(100, 1600)
    env = np.sqrt(np.mean(frames_50 * frames_50, axis=1) + 1e-12)
    env_z = (env - env.mean()) / (env.std() + 1e-8)
    mod_spec = np.abs(np.fft.rfft(env_z)) ** 2
    mod_freqs = np.fft.rfftfreq(len(env_z), d=0.05)
    m_band = (mod_freqs >= 2.0) & (mod_freqs <= 8.0)
    mod_2_8hz = float(mod_spec[m_band].sum() / (mod_spec[1:].sum() + 1e-8))

    zcr_mean = float(np.mean(x[:-1] * x[1:] < 0))

    seg = frames[:, 1088:2112] * _HANN_1024[None, :]
    mag = np.abs(np.fft.rfft(seg, axis=1)) + 1e-8
    pwr = mag * mag
    freqs = _FREQS_1024

    tot_pwr = pwr.sum(axis=1, keepdims=True) + 1e-12
    mean_pwr = pwr.mean(axis=0)
    tot_mean_pwr = float(mean_pwr.sum()) + 1e-12

    def band_frac(f0, f1):
        m = (freqs >= f0) & (freqs < f1)
        return float(mean_pwr[m].sum() / tot_mean_pwr)

    b1 = band_frac(80, 300)
    b2 = band_frac(300, 1000)
    b3 = band_frac(1000, 3500)
    b4 = band_frac(3500, 8000)
    b5 = band_frac(8000, 16000)
    low_to_mid = float(np.log((b1 + 1e-5) / (b3 + 1e-5)))

    cent_f = (pwr * freqs[None, :]).sum(axis=1) / tot_pwr[:, 0]
    centroid_mean_khz = float(np.mean(cent_f) / 1000.0)
    centroid_std_khz = float(np.std(cent_f) / 1000.0)
    bw_f = np.sqrt(((freqs[None, :] - cent_f[:, None]) ** 2 * pwr).sum(axis=1) / tot_pwr[:, 0] + 1e-8)
    bandwidth_mean_khz = float(np.mean(bw_f) / 1000.0)

    geo_mean = np.exp(np.mean(np.log(pwr), axis=1))
    arith_mean = np.mean(pwr, axis=1) + 1e-12
    flatness_mean = float(np.mean(geo_mean / arith_mean))

    out = np.array([
        log_rms_mean, rms_cv, rms_max_over_med, crest_factor,
        b1, b2, b3, b4, b5,
        low_to_mid, centroid_mean_khz, centroid_std_khz,
        bandwidth_mean_khz, flatness_mean, zcr_mean, mod_2_8hz,
    ], dtype=np.float32)
    return np.nan_to_num(out, nan=0.0, posinf=0.0, neginf=0.0)


def compute_moto_dsp_24_array(x_in: np.ndarray) -> np.ndarray:
    """Extrae 24 rasgos físicos de motor (idéntico a scripts/47_train_stage2_moto_refiner.py)."""
    try:
        x = np.ascontiguousarray(x_in, dtype=np.float32)
        if len(x) < 16000:
            return np.zeros(24, dtype=np.float32)
        x = x - np.mean(x)
        rms = float(np.sqrt(np.mean(x * x) + 1e-12))
        x = x / (rms + 1e-7)

        n_fft, hop = 1024, 512
        n_frames = max(1, (len(x) - n_fft) // hop + 1)
        strides = (x.strides[0] * hop, x.strides[0])
        frames = np.lib.stride_tricks.as_strided(x, shape=(n_frames, n_fft), strides=strides) * _HANN_1024[None, :]
        spec = np.abs(np.fft.rfft(frames, axis=1)) ** 2 + 1e-10
        freqs = _FREQS_1024

        bands = [(30, 140), (140, 350), (350, 800), (800, 1600), (1600, 3200), (3200, 7000)]
        tot_e = spec[:, (freqs >= 30) & (freqs <= 7000)].sum(axis=1) + 1e-10
        band_ratios = []
        for f0, f1 in bands:
            bm = (freqs >= f0) & (freqs < f1)
            br = spec[:, bm].sum(axis=1) / tot_e
            band_ratios.append(float(np.mean(br)))

        m_mask = (freqs >= 80) & (freqs <= 2500)
        f_m = freqs[m_mask]
        s_m = spec[:, m_mask]
        s_m_sum = s_m.sum(axis=1) + 1e-10
        cent = (s_m * f_m[None, :]).sum(axis=1) / s_m_sum
        d_cent = np.diff(cent) if len(cent) > 1 else np.zeros(1, dtype=np.float32)
        peak_f = f_m[np.argmax(s_m, axis=1)]
        d_peak = np.diff(peak_f) if len(peak_f) > 1 else np.zeros(1, dtype=np.float32)

        flats = []
        for f0, f1 in [(80, 400), (400, 1200), (1200, 3000)]:
            bm = (freqs >= f0) & (freqs < f1)
            sb = spec[:, bm]
            gm = np.exp(np.mean(np.log(sb + 1e-10), axis=1))
            am = np.mean(sb, axis=1) + 1e-10
            flats.append(float(np.mean(gm / am)))

        crest_m = float(np.mean(s_m.max(axis=1) / (s_m.mean(axis=1) + 1e-10)))
        crest_p90 = float(np.percentile(s_m.max(axis=1) / (s_m.mean(axis=1) + 1e-10), 90))

        xb = sosfilt(_SOS_BP_MOTOR, x)
        n_env = len(xb) // 64
        env = np.sqrt(np.mean(xb[: n_env * 64].reshape(n_env, 64) ** 2, axis=1) + 1e-10)
        env = env - np.mean(env)
        env_spec = np.abs(np.fft.rfft(env)) ** 2 + 1e-10
        efreqs = np.fft.rfftfreq(len(env), 64.0 / SR)
        e_tot = float(env_spec[(efreqs >= 5) & (efreqs <= 180)].sum() + 1e-10)
        mod_low = float(env_spec[(efreqs >= 5) & (efreqs < 25)].sum() / e_tot)
        mod_mid = float(env_spec[(efreqs >= 25) & (efreqs < 65)].sum() / e_tot)
        mod_hi = float(env_spec[(efreqs >= 65) & (efreqs <= 130)].sum() / e_tot)
        mod_peak_ratio = float(
            env_spec[(efreqs >= 25) & (efreqs <= 130)].max()
            / (env_spec[(efreqs >= 25) & (efreqs <= 130)].mean() + 1e-10)
        )

        frame_e_db = 10.0 * np.log10(tot_e)
        e_std = float(np.std(frame_e_db))
        e_range = float(np.percentile(frame_e_db, 95) - np.percentile(frame_e_db, 10))

        feats = np.array(
            band_ratios
            + [
                float(np.mean(cent)) / 1000.0,
                float(np.std(cent)) / 1000.0,
                float(np.percentile(np.abs(d_cent), 90)) / 100.0,
                float(np.mean(peak_f)) / 1000.0,
                float(np.std(peak_f)) / 1000.0,
                float(np.percentile(np.abs(d_peak), 90)) / 100.0,
            ]
            + flats
            + [np.log1p(crest_m), np.log1p(crest_p90)]
            + [mod_low, mod_mid, mod_hi, np.log1p(mod_peak_ratio)]
            + [e_std, e_range, np.log10(rms + 1e-6)],
            dtype=np.float32,
        )
        return np.nan_to_num(feats, nan=0.0, posinf=0.0, neginf=0.0)
    except Exception:
        return np.zeros(24, dtype=np.float32)


# ===================================================================
#  2. ARQUITECTURAS PYTORCH GPU (v7-SED, v8-LowBand, BarkCNN-SED)
# ===================================================================
class DualMelPCENFrontend(nn.Module):
    def __init__(self, sr=SR, n_fft=1024, win_length=800, hop_length=320, n_mels=128):
        super().__init__()
        self.n_fft = n_fft
        self.win_length = win_length
        self.hop_length = hop_length
        self.n_mels = n_mels
        self.register_buffer("window", torch.hann_window(win_length))
        mel_fb = librosa.filters.mel(sr=sr, n_fft=n_fft, n_mels=n_mels, fmin=0.0, fmax=15000.0).astype(np.float32)
        self.register_buffer("mel_fb", torch.from_numpy(mel_fb))
        k_len = 41
        t = torch.arange(k_len, dtype=torch.float32)
        kern = 0.08 * ((1.0 - 0.08) ** t)
        kern = torch.flip(kern / kern.sum(), dims=[0]).view(1, 1, k_len)
        self.register_buffer("pcen_kern", kern.repeat(n_mels, 1, 1))
        self.pcen_pad = k_len - 1

    def forward(self, wav: torch.Tensor) -> torch.Tensor:
        x = torch.cat([wav[:, :1], wav[:, 1:] - 0.97 * wav[:, :-1]], dim=1)
        stft = torch.stft(
            x, n_fft=self.n_fft, hop_length=self.hop_length, win_length=self.win_length,
            window=self.window, center=True, return_complex=True,
        )
        power = stft.real ** 2 + stft.imag ** 2
        mel = torch.matmul(self.mel_fb, power)[:, :, :500]
        log_mel = (torch.log(mel + 1e-5) + 4.5) / 5.0
        smooth = F.conv1d(F.pad(mel, (self.pcen_pad, 0), mode="replicate"), self.pcen_kern, groups=self.n_mels)
        agc = mel / ((1e-6 + smooth).pow(0.80))
        pcen = (agc + 2.0).pow(0.50) - (2.0 ** 0.50)
        p_mean = pcen.mean(dim=(1, 2), keepdim=True)
        p_std = pcen.std(dim=(1, 2), keepdim=True).clamp(min=1e-4)
        pcen_n = (pcen - p_mean) / p_std
        return torch.stack([log_mel, pcen_n], dim=1)


class V7SedEdgeNet(nn.Module):
    def __init__(self, mn_backbone: nn.Module, n_classes: int = 19):
        super().__init__()
        self.features = copy.deepcopy(mn_backbone.features)
        old_conv = self.features[0][0]
        self.features[0][0] = nn.Conv2d(
            2, old_conv.out_channels,
            kernel_size=old_conv.kernel_size, stride=old_conv.stride,
            padding=old_conv.padding, bias=(old_conv.bias is not None),
        )
        self.freq_weights = nn.Parameter(torch.ones(1, 960, 4, 1) / 4.0)
        self.sed_conv = nn.Sequential(
            nn.Conv1d(1920, 320, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(320),
            nn.GELU(),
            nn.Dropout(0.30),
        )
        self.frame_cls = nn.Conv1d(320, n_classes, kernel_size=1)
        self.frame_att = nn.Conv1d(320, n_classes, kernel_size=1)
        self.global_head = nn.Sequential(nn.LayerNorm(640), nn.Dropout(0.35), nn.Linear(640, n_classes))
        self.alpha_mix = nn.Parameter(torch.tensor(0.5))

    def forward(self, spec2ch: torch.Tensor):
        fmap = self.features(spec2ch)
        fw = F.softmax(self.freq_weights, dim=2)
        seq = torch.cat([(fmap * fw).sum(dim=2), fmap.max(dim=2).values], dim=1)
        h = self.sed_conv(seq)
        frame_logits = self.frame_cls(h)
        att = F.softmax(self.frame_att(h), dim=2)
        clip_att_logits = (frame_logits * att).sum(dim=2)
        clip_glob_logits = self.global_head(torch.cat([h.max(dim=2).values, h.mean(dim=2)], dim=1))
        w = torch.sigmoid(self.alpha_mix)
        return w * clip_att_logits + (1.0 - w) * clip_glob_logits, frame_logits


class LowBandZoomFrontend(nn.Module):
    def __init__(self):
        super().__init__()
        self.register_buffer("window", torch.hann_window(1024))
        mel_fb = librosa.filters.mel(sr=SR, n_fft=2048, n_mels=96, fmin=80.0, fmax=2400.0).astype(np.float32)
        self.register_buffer("mel_fb", torch.from_numpy(mel_fb))
        k_len = 35
        t = torch.arange(k_len, dtype=torch.float32)
        kern = 0.09 * ((1.0 - 0.09) ** t)
        kern = torch.flip(kern / kern.sum(), dims=[0]).view(1, 1, k_len)
        self.register_buffer("pcen_kern", kern.repeat(96, 1, 1))
        self.pcen_pad = k_len - 1

    def forward(self, wav: torch.Tensor) -> torch.Tensor:
        stft = torch.stft(
            wav, n_fft=2048, hop_length=320, win_length=1024,
            window=self.window, center=True, return_complex=True,
        )
        power = stft.real ** 2 + stft.imag ** 2
        mel = torch.matmul(self.mel_fb, power)[:, :, :500]
        lm = torch.log(mel + 1e-6)
        lm = (lm - lm.mean(dim=(1, 2), keepdim=True)) / lm.std(dim=(1, 2), keepdim=True).clamp(min=1e-4)
        smooth = F.conv1d(F.pad(mel, (self.pcen_pad, 0), mode="replicate"), self.pcen_kern, groups=96)
        pcen = (mel / (1e-6 + smooth).pow(0.85) + 2.0).pow(0.50) - (2.0 ** 0.50)
        pcen = (pcen - pcen.mean(dim=(1, 2), keepdim=True)) / pcen.std(dim=(1, 2), keepdim=True).clamp(min=1e-4)
        d_lm = lm - F.pad(lm[:, :, :-2], (2, 0), mode="replicate")
        d_lm = d_lm / d_lm.std(dim=(1, 2), keepdim=True).clamp(min=1e-4)
        return torch.stack([lm, pcen, d_lm], dim=1)


class SEBlock2d(nn.Module):
    def __init__(self, c: int, r: int = 4):
        super().__init__()
        self.fc = nn.Sequential(
            nn.AdaptiveAvgPool2d(1), nn.Flatten(),
            nn.Linear(c, max(8, c // r)), nn.GELU(),
            nn.Linear(max(8, c // r), c), nn.Sigmoid(),
        )

    def forward(self, x):
        return x * self.fc(x).unsqueeze(-1).unsqueeze(-1)


class ResBlock2d(nn.Module):
    def __init__(self, c_in: int, c_out: int, stride=(1, 1)):
        super().__init__()
        self.conv1 = nn.Conv2d(c_in, c_out, 3, stride=stride, padding=1, bias=False)
        self.bn1 = nn.BatchNorm2d(c_out)
        self.conv2 = nn.Conv2d(c_out, c_out, 3, padding=1, bias=False)
        self.bn2 = nn.BatchNorm2d(c_out)
        self.se = SEBlock2d(c_out)
        self.skip = (
            nn.Sequential(nn.Conv2d(c_in, c_out, 1, stride=stride, bias=False), nn.BatchNorm2d(c_out))
            if (c_in != c_out or stride != (1, 1))
            else nn.Identity()
        )

    def forward(self, x):
        h = F.gelu(self.bn1(self.conv1(x)))
        h = self.se(self.bn2(self.conv2(h)))
        return F.gelu(h + self.skip(x))


class LowBandZoomSedNet(nn.Module):
    def __init__(self, n_classes: int = 19):
        super().__init__()
        self.stem = nn.Sequential(
            nn.Conv2d(3, 32, kernel_size=3, stride=(2, 2), padding=1, bias=False),
            nn.BatchNorm2d(32),
            nn.GELU(),
        )
        self.stage1 = nn.Sequential(ResBlock2d(32, 64, stride=(2, 2)), ResBlock2d(64, 64))
        self.stage2 = nn.Sequential(ResBlock2d(64, 128, stride=(2, 2)), ResBlock2d(128, 128))
        self.stage3 = nn.Sequential(ResBlock2d(128, 192, stride=(2, 2)), ResBlock2d(192, 192))
        self.stage4 = nn.Sequential(ResBlock2d(192, 256, stride=(2, 1)), ResBlock2d(256, 256))
        self.freq_w = nn.Parameter(torch.ones(1, 256, 3, 1) / 3.0)
        self.sed_conv = nn.Sequential(
            nn.Conv1d(512, 256, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(256),
            nn.GELU(),
            nn.Dropout(0.30),
        )
        self.frame_cls = nn.Conv1d(256, n_classes, kernel_size=1)
        self.frame_att = nn.Conv1d(256, n_classes, kernel_size=1)
        self.global_head = nn.Sequential(nn.LayerNorm(512), nn.Dropout(0.35), nn.Linear(512, n_classes))
        self.alpha_mix = nn.Parameter(torch.tensor(0.5))

    def forward(self, spec3: torch.Tensor):
        h = self.stage4(self.stage3(self.stage2(self.stage1(self.stem(spec3)))))
        fw = F.softmax(self.freq_w, dim=2)
        seq = torch.cat([(h * fw).sum(dim=2), h.max(dim=2).values], dim=1)
        s = self.sed_conv(seq)
        frame_z = self.frame_cls(s)
        att = F.softmax(self.frame_att(s), dim=2)
        clip_att = (frame_z * att).sum(dim=2)
        clip_glob = self.global_head(torch.cat([s.max(dim=2).values, s.mean(dim=2)], dim=1))
        w = torch.sigmoid(self.alpha_mix)
        return w * clip_att + (1.0 - w) * clip_glob, frame_z


class BarkBandFrontend(nn.Module):
    def __init__(self):
        super().__init__()
        self.mel = torchaudio.transforms.MelSpectrogram(
            sample_rate=SR, n_fft=1024, win_length=1024, hop_length=320,
            f_min=220.0, f_max=3600.0, n_mels=96, power=1.0,
        )

    def forward(self, wav: torch.Tensor) -> torch.Tensor:
        m = self.mel(wav)[:, :, :500]
        lm = torch.log(m + 1e-5)
        lm = (lm - lm.mean(dim=(1, 2), keepdim=True)) / (lm.std(dim=(1, 2), keepdim=True) + 1e-5)
        bg = F.avg_pool1d(m, kernel_size=61, stride=1, padding=30)
        pcen = torch.pow(m / (bg + 1e-4) + 1.0, 0.5) - 1.0
        pcen = (pcen - pcen.mean(dim=(1, 2), keepdim=True)) / (pcen.std(dim=(1, 2), keepdim=True) + 1e-5)
        d = lm[:, :, 2:] - lm[:, :, :-2]
        d = F.pad(F.relu(d), (1, 1))
        d = (d - d.mean(dim=(1, 2), keepdim=True)) / (d.std(dim=(1, 2), keepdim=True) + 1e-5)
        return torch.stack([lm, pcen, d], dim=1)


class BarkCNNSED(nn.Module):
    def __init__(self, mn_backbone: nn.Module, n_classes: int = 5):
        super().__init__()
        self.features = copy.deepcopy(mn_backbone.features)
        c0 = self.features[0][0]
        self.features[0][0] = nn.Conv2d(
            3, c0.out_channels, kernel_size=c0.kernel_size,
            stride=c0.stride, padding=c0.padding, bias=(c0.bias is not None),
        )
        self.proj = nn.Sequential(
            nn.Conv1d(960, 256, kernel_size=1),
            nn.BatchNorm1d(256),
            nn.GELU(),
            nn.Dropout(0.25),
        )
        self.att = nn.Conv1d(256, n_classes, kernel_size=1)
        self.cls = nn.Conv1d(256, n_classes, kernel_size=1)

    def forward(self, x: torch.Tensor):
        f = self.features(x)
        ft = 0.5 * f.mean(dim=2) + 0.5 * f.amax(dim=2)
        ft = F.interpolate(ft, size=32, mode="linear", align_corners=False)
        h = self.proj(ft)
        frame_logits = self.cls(h)
        att_w = F.softmax(self.att(h), dim=2)
        clip_att = (frame_logits * att_w).sum(dim=2)
        top3 = torch.topk(frame_logits, k=3, dim=2).values.mean(dim=2)
        return 0.65 * clip_att + 0.35 * top3, frame_logits


def _make_ort(path: Path) -> ort.InferenceSession:
    so = ort.SessionOptions()
    so.intra_op_num_threads = 2
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    return ort.InferenceSession(str(path), sess_options=so, providers=["CPUExecutionProvider"])


# ===================================================================
#  3. INFERENCIA COMPLETA POR AUDIO (Amenazas_V2)
# ===================================================================
def create_sliding_windows_from_waveform(waveform, sr0, sr=SR, win_sec=WINDOW_SEC, hop_s=HOP_SEC):
    noise_amp = 0.005
    if not torch.is_tensor(waveform):
        waveform = torch.as_tensor(waveform, dtype=torch.float32)
    if waveform.ndim == 1:
        waveform = waveform.unsqueeze(0)
    if waveform.shape[0] > 1:
        waveform = waveform.mean(dim=0, keepdim=True)
    if sr0 != sr:
        waveform = torchaudio.transforms.Resample(sr0, sr)(waveform)

    max_val = waveform.abs().max()
    if max_val > 1:
        waveform = waveform / max_val

    frames = waveform.shape[1]
    win_frames = int(win_sec * sr)
    hop_frames = int(hop_s * sr)
    if frames < win_frames:
        pad_needed = win_frames - frames
        pad_left = pad_needed // 2
        pad_right = pad_needed - pad_left
        noise_left = torch.randn((1, pad_left)) * noise_amp
        noise_right = torch.randn((1, pad_right)) * noise_amp
        padded = torch.cat([noise_left, waveform, noise_right], dim=1)
        return padded.numpy().astype(np.float32), [0.0]

    windows = waveform.unfold(1, win_frames, hop_frames).permute(1, 0, 2).squeeze(1).contiguous()
    start_times = [x * hop_s for x in range(windows.shape[0])]
    return windows.numpy().astype(np.float32), start_times


def create_sliding_windows_exact(path, sr=SR, win_sec=WINDOW_SEC, hop_s=HOP_SEC):
    try:
        waveform, sr0 = load_audio_robust(path)
        return create_sliding_windows_from_waveform(waveform, sr0, sr, win_sec, hop_s)
    except Exception as e:
        print(f"\n[ERROR DE LECTURA] No se pudo cargar el archivo: {os.path.basename(path)}. Razón: {e}\n")
        return None, []

def analizar_audio(audio_path: str | None, tf_embedding_model, audio_waveform=None, audio_sr=SR) -> pd.DataFrame | list:
    global worker_models
    if worker_models is None or tf_embedding_model is None:
        return []

    if audio_waveform is None:
        audio_segments, segment_start_times = create_sliding_windows_exact(audio_path, SR, WINDOW_SEC, HOP_SEC)
    else:
        audio_segments, segment_start_times = create_sliding_windows_from_waveform(
            audio_waveform, audio_sr, SR, WINDOW_SEC, HOP_SEC,
        )
    if audio_segments is None or len(audio_segments) == 0:
        return []

    n_win = audio_segments.shape[0]
    device = worker_models["device"]
    CPU_BATCH = max(1, int(os.getenv("INFERENCE_BATCH_SIZE", "1")))
    embedding_function = tf_embedding_model.signatures['serving_default']

    # 1) Google Perch 2 (TF GPU) -> Xp [N, 1536]
    xp_list = []
    for i in range(0, n_win, CPU_BATCH):
        batch_cpu = audio_segments[i : i + CPU_BATCH]
        out_tf = embedding_function(inputs=tf.convert_to_tensor(batch_cpu, dtype=tf.float32))
        emb_np = out_tf["embedding"].numpy() if "embedding" in out_tf else out_tf[list(out_tf.keys())[0]].numpy()
        xp_list.append(emb_np.astype(np.float32))
    Xp = np.concatenate(xp_list, axis=0)

    # 2) CNNs Stage-1 en PyTorch CUDA GPU: mn10_as + v7-SED + v8-LowBand
    la_list, xa_list, p7_list, p8_list = [], [], [], []
    use_amp = False
    with torch.no_grad():
        for i in range(0, n_win, CPU_BATCH):
            wav_b = torch.from_numpy(audio_segments[i : i + CPU_BATCH]).to(device)
            mel_mn = worker_models["mel_mn10"](wav_b).unsqueeze(1)
            sp7 = worker_models["fe7"](wav_b)
            sp8 = worker_models["fe8"](wav_b)
            with torch.amp.autocast("cpu", enabled=False):
                logits_mn, emb_mn = worker_models["mn10"](mel_mn)
                z7, _ = worker_models["v7"](sp7)
                z8, _ = worker_models["v8"](sp8)
            la_list.append(logits_mn.float().cpu().numpy())
            xa_list.append(emb_mn.float().cpu().numpy())
            p7_list.append(collapse_probs_19_to_13(softmax_np(z7.float().cpu().numpy())))
            p8_list.append(collapse_probs_19_to_13(softmax_np(z8.float().cpu().numpy())))

    La = np.concatenate(la_list, axis=0)
    Xa = np.concatenate(xa_list, axis=0)
    p7 = np.concatenate(p7_list, axis=0)
    p8 = np.concatenate(p8_list, axis=0)

    # 3) DSP 16-d + Features Contextuales (Delta-Archivo 0.65 + Contexto Temporal ±35s)
    Xd16 = np.vstack([compute_dsp_16_array(audio_segments[i]) for i in range(n_win)]).astype(np.float32)

    ep = l2n(Xp)
    ea = l2n(Xa)
    pa = sig_np(La)

    if n_win >= 4:
        dp = l2n(ep - 0.65 * ep.mean(axis=0, keepdims=True))
        da = l2n(ea - 0.65 * ea.mean(axis=0, keepdims=True))
    else:
        dp = ep.copy()
        da = ea.copy()

    ctx_pa = pa.copy()
    ctx_ea = ea.copy()
    if n_win > 1:
        starts_np = np.array(segment_start_times, dtype=np.float32)
        for i in range(n_win):
            neigh = np.where(np.abs(starts_np - starts_np[i]) <= 35.0)[0]
            if len(neigh) > 1:
                ctx_pa[i] = 0.55 * pa[neigh].max(axis=0) + 0.45 * pa[neigh].mean(axis=0)
                ctx_ea[i] = ea[neigh].mean(axis=0)
        ctx_ea = l2n(ctx_ea)

    # 4) Stage-1 Edge Head v9.1-RealDA INT8 (ONNX CPU) + Triple Blend 0.60/0.20/0.20
    Xd16_n = ((Xd16 - worker_models["mu16"]) / worker_models["sd16"]).astype(np.float32)
    base_feed = {
        "ep": ep, "dp": dp, "ea": ea, "da": da,
        "pa": pa, "ctx_pa": ctx_pa, "ctx_ea": ctx_ea,
    }
    lg_s1 = worker_models["sess_s1"].run(None, {**base_feed, "dsp": Xd16_n})[0]
    p_s1_e = softmax_np(lg_s1)
    p_s1 = 0.60 * p_s1_e + 0.20 * p7 + 0.20 * p8

    mult_oof = worker_models["mult_oof"]
    s1_pred = np.argmax(p_s1 * mult_oof[None, :], axis=1)

    # 5) Stage-2 Moto Universal (condicional: solo en ventanas candidatas a moto/vehiculo)
    p_base = p_s1.copy()
    gu_m = (s1_pred == 1) | (p_s1[:, 1] >= 0.06)
    need_moto = gu_m | (s1_pred == 7)

    if need_moto.any():
        X_mdsp = np.zeros((n_win, 24), dtype=np.float32)
        for idx_m in np.where(need_moto)[0]:
            X_mdsp[idx_m] = compute_moto_dsp_24_array(audio_segments[idx_m])

        if gu_m.any():
            idx_g = np.where(gu_m)[0]
            mdsp_g = X_mdsp[idx_g]
            md_l2 = l2n(np.clip((mdsp_g - worker_models["mdsp_mean"]) / worker_models["mdsp_scale"], -5.0, 5.0))
            x_ef = l2n(np.hstack([ep[idx_g], ea[idx_g], 0.5 * md_l2]))

            lse_c, max_c = [], []
            for c in range(6):
                sim = x_ef @ worker_models[f"C_{c}"].T
                lse_c.append(0.12 * np.log(np.exp(sim / 0.12).mean(axis=1) + 1e-12))
                max_c.append(sim.max(axis=1))
            lm = np.stack(lse_c, axis=1)
            mm = np.stack(max_c, axis=1)
            pf_m = np.hstack([
                lm,
                lm[:, 0:1] - lm[:, 1:5],
                lm[:, 0:1] - lm[:, 1:].max(axis=1, keepdims=True),
                mm[:, 0:1] - mm[:, 1:].max(axis=1, keepdims=True),
            ]).astype(np.float32)

            Xd52_g = ((np.hstack([Xd16[idx_g], mdsp_g, pf_m]) - worker_models["dsp52_mean"]) / worker_models["dsp52_std"]).astype(np.float32)
            feed_m6 = {k: v[idx_g] for k, v in base_feed.items()}
            feed_m6["dsp"] = Xd52_g
            p6_m = softmax_np(worker_models["sess_m6"].run(None, feed_m6)[0])
            p6_m = p6_m * np.array([worker_models["boost_moto"], 1.0, 1.0, 1.0, 1.0, 1.0], dtype=np.float32)[None, :]
            p6_m /= (p6_m.sum(axis=1, keepdims=True) + 1e-8)

            p_s1_6m = np.column_stack([p_base[idx_g, c] for c in CLS5_M] + [p_base[idx_g][:, OTHER_M].sum(axis=1)])
            p_s1_6m /= (p_s1_6m.sum(axis=1, keepdims=True) + 1e-8)
            pm6 = 0.50 * p_s1_6m + 0.50 * p6_m
            for k, cid in enumerate(CLS5_M):
                p_base[idx_g, cid] = pm6[:, k]
            sc_om = pm6[:, 5] / (p_s1[idx_g][:, OTHER_M].sum(axis=1) + 1e-8)
            for oid in OTHER_M:
                p_base[idx_g, oid] *= sc_om

        cur2 = np.argmax(p_base * mult_oof[None, :], axis=1)
        g2m = np.isin(cur2, [1, 7])
        if g2m.any():
            idx_2 = np.where(g2m)[0]
            # Si alguna ventana entró a {1, 7} tras 6-way sin haber calculado MotoDSP antes
            for j in idx_2:
                if not need_moto[j]:
                    X_mdsp[j] = compute_moto_dsp_24_array(audio_segments[j])
            Xd40_2 = ((np.hstack([Xd16[idx_2], X_mdsp[idx_2]]) - worker_models["mu40"]) / worker_models["sd40"]).astype(np.float32)
            feed_v1 = {k: v[idx_2] for k, v in base_feed.items()}
            feed_v1["dsp"] = Xd40_2
            lg_v1 = worker_models["sess_v1"].run(None, feed_v1)[0].reshape(-1)
            v1_th = worker_models["v1_th"]
            p_v1 = 1.0 / (1.0 + np.exp(-np.clip(lg_v1 - np.log(v1_th / (1.0 - v1_th)), -30.0, 30.0)))
            m2 = p_base[idx_2, 1] + p_base[idx_2, 7]
            pf = 0.50 * (p_base[idx_2, 1] / (m2 + 1e-8)) + 0.50 * p_v1
            p_base[idx_2, 1] = m2 * pf
            p_base[idx_2, 7] = m2 * (1.0 - pf)

    # 6) Stage-2 BarkCNN-SED (PyTorch CUDA GPU, sobre candidatas a perro o rescate en bosque/veh/anim/musica)
    p_out = p_base.copy()
    base_pred = np.argmax(p_base * mult_oof[None, :], axis=1)
    cand_b = (base_pred == 2) | np.isin(base_pred, [12, 7, 10, 11])
    if cand_b.any():
        idx_c = np.where(cand_b)[0]
        # Normalización RMS exacta de BarkDataset
        seg_b = audio_segments[idx_c]
        rms_b = np.sqrt(np.mean(seg_b * seg_b, axis=1, keepdims=True) + 1e-12)
        seg_b_norm = (seg_b / (rms_b + 1e-6)).astype(np.float32)

        pb_list = []
        with torch.no_grad():
            for i in range(0, len(idx_c), CPU_BATCH):
                wb = torch.from_numpy(seg_b_norm[i : i + CPU_BATCH]).to(device)
                sp_bk = worker_models["fe_bk"](wb)
                with torch.amp.autocast("cpu", enabled=False):
                    cl_bk, _ = worker_models["bark"](sp_bk)
                pb_list.append(softmax_np(cl_bk.float().cpu().numpy()))
        pb_raw = np.concatenate(pb_list, axis=0)
        mp = worker_models["bark_mult"]
        pb_cal = pb_raw * np.array([mp, 1.0, 1.0, 1.0, 1.0], dtype=np.float32)[None, :]
        pb_cal /= (pb_cal.sum(axis=1, keepdims=True) + 1e-8)

        # Compuerta exacta validada en evaluación final (rescate de ladridos cortos/lejanos)
        sel_local = (
            (base_pred[idx_c] == 2)
            | ((p_base[idx_c, 2] >= 0.025) | (pb_cal[:, 0] >= 0.35))
        )
        if sel_local.any():
            idx_gb = idx_c[sel_local]
            pb_sel = pb_cal[sel_local]
            p_b5 = np.column_stack([p_out[idx_gb, c] for c in CLS4_P] + [p_out[idx_gb][:, OTHER_B].sum(axis=1)])
            p_b5 /= (p_b5.sum(axis=1, keepdims=True) + 1e-8)
            pm = 0.55 * p_b5 + 0.45 * pb_sel
            for k, cid in enumerate(CLS4_P):
                p_out[idx_gb, cid] = pm[:, k]
            sc_o = pm[:, 4] / (p_base[idx_gb][:, OTHER_B].sum(axis=1) + 1e-8)
            for oid in OTHER_B:
                p_out[idx_gb, oid] *= sc_o

    # 7) Probabilidades calibradas finales (suman 1.0000 y su argmax coincide con el modelo calibrado)
    p_final = p_out * mult_oof[None, :]
    p_final = p_final / (p_final.sum(axis=1, keepdims=True) + 1e-8)

    df_result = pd.DataFrame({
        "file": [audio_path or "live_microphone"] * n_win,
        "start_time": segment_start_times,
        "end_time": [t + WINDOW_SEC for t in segment_start_times],
    })
    for c, cname in enumerate(ALL13_NAMES):
        df_result[cname] = p_final[:, c]

    return df_result


# ===================================================================
#  4. INICIALIZACIÓN DEL WORKER GPU (Esquema TinamusDockerizado)
# ===================================================================
def init_worker(modelos_dir_str: str, bark_mult: float):
    global tf_model_worker, worker_models

    os.environ['TF_XLA_FLAGS'] = '--tf_xla_enable_xla_devices=false'
    os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

    try:
        tf.config.set_visible_devices([], "GPU")
    except RuntimeError as exc:
        raise RuntimeError("TensorFlow initialized before CPU-only device selection") from exc
    torch.set_num_threads(max(1, int(os.getenv("TORCH_NUM_THREADS", "1"))))
    device = torch.device("cpu")
    print(f"[Worker {os.getpid()}] CPU-only inference enabled.", flush=True)

    # 1) Cargar Google Perch 2 (mismo patch torch.device("gpu") -> "cuda" que TinamusDockerizado)
    try:
        print(f"[Worker {os.getpid()}] Cargando extractor Perch2...", flush=True)
        _original_device = torch.device
        def patched_device(x=None):
            if x == "gpu":
                x = "cpu"
            return _original_device(x)
        try:
            torch.device = patched_device
            tf_model_worker = bmz.Perch2().tf_model
        finally:
            torch.device = _original_device
    except Exception as e:
        print(f"[Worker {os.getpid()}] FALLO AL CARGAR Perch2: {e}", flush=True)
        return

    # 2) Cargar modelos propios de Amenazas_V2 (PyTorch GPU + ONNX CPU)
    try:
        mdir = Path(modelos_dir_str)
        print(f"[Worker {os.getpid()}] Cargando arquitectura completa Amenazas_V2 desde '{mdir}'...")

        # Silenciar el print(m) de EfficientAT al construir arquitectura
        import contextlib, io
        from models.mn.model import get_model as get_mn
        from models.preprocess import AugmentMelSTFT

        with contextlib.redirect_stdout(io.StringIO()):
            mn_base = get_mn(width_mult=1.0, pretrained_name=None)
        mn_base.load_state_dict(torch.load(mdir / "mn10_as_mAP_471.pt", map_location="cpu", weights_only=False))
        mn_base.eval()

        mel_mn10 = AugmentMelSTFT(
            n_mels=128, sr=SR, win_length=800, hopsize=320, n_fft=1024,
            freqm=0, timem=0, fmin=0.0, fmax=None, fmin_aug_range=1, fmax_aug_range=1,
        ).to(device).eval()

        v7_net = V7SedEdgeNet(mn_base, n_classes=19)
        v7_net.load_state_dict(torch.load(mdir / "v7_sed_edge_best.pt", map_location="cpu", weights_only=False))
        v7_net = v7_net.to(device).eval()
        fe7 = DualMelPCENFrontend().to(device).eval()

        v8_net = LowBandZoomSedNet(n_classes=19)
        v8_net.load_state_dict(torch.load(mdir / "v8_lowband_zoom_best.pt", map_location="cpu", weights_only=False))
        v8_net = v8_net.to(device).eval()
        fe8 = LowBandZoomFrontend().to(device).eval()

        bark_net = BarkCNNSED(mn_base, n_classes=5)
        bark_net.load_state_dict(torch.load(mdir / "stage2_bark_cnn_best.pt", map_location="cpu", weights_only=False))
        bark_net = bark_net.to(device).eval()
        fe_bk = BarkBandFrontend().to(device).eval()

        mn10 = mn_base.to(device).eval()

        # Cabezales ONNX INT8 en CPU (<0.2 ms total por audio de 2 min)
        sess_s1 = _make_ort(mdir / "edge_head_v9_1_real_da_int8.onnx")
        sess_m6 = _make_ort(mdir / "stage2_moto_6way_int8.onnx")
        sess_v1 = _make_ort(mdir / "stage2_moto_refiner_int8.onnx")

        zn = np.load(mdir / "norm_and_config_amenazas_v2.npz")
        z6 = np.load(mdir / "stage2_6way_norm_and_protos.npz")

        worker_models = {
            "device": device,
            "mel_mn10": mel_mn10,
            "mn10": mn10,
            "fe7": fe7,
            "v7": v7_net,
            "fe8": fe8,
            "v8": v8_net,
            "fe_bk": fe_bk,
            "bark": bark_net,
            "sess_s1": sess_s1,
            "sess_m6": sess_m6,
            "sess_v1": sess_v1,
            "mu16": zn["mu16"].astype(np.float32),
            "sd16": zn["sd16"].astype(np.float32),
            "mu40": zn["mu40"].astype(np.float32),
            "sd40": zn["sd40"].astype(np.float32),
            "mult_oof": zn["mult_oof"].astype(np.float32),
            "v1_th": float(zn["v1_th"][0]),
            "boost_moto": float(zn["boost_moto"][0]),
            "bark_mult": float(bark_mult),
            "mdsp_mean": z6["mdsp_mean"].astype(np.float32),
            "mdsp_scale": z6["mdsp_scale"].astype(np.float32),
            "dsp52_mean": z6["dsp52_mean"].astype(np.float32),
            "dsp52_std": z6["dsp52_std"].astype(np.float32),
        }
        for c in range(6):
            worker_models[f"C_{c}"] = z6[f"C_{c}"].astype(np.float32)

        print(f"[Worker {os.getpid()}] ✅ Amenazas_V2 cargado en {device} (13 clases | BARK_MULT={bark_mult:.2f}).")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"[Worker {os.getpid()}] ❌ FALLO AL CARGAR Amenazas_V2: {e}")
        worker_models = None


def process_chunk_task(chunk_of_original_paths):
    global total_worker_audios
    if tf_model_worker is None or worker_models is None:
        return {}

    results_map_for_this_chunk = {}
    pid = os.getpid()

    for idx, original_path in enumerate(chunk_of_original_paths):
        file_name = os.path.basename(original_path)
        print(f"[Worker {pid}] ⚙️  Procesando: {file_name}", flush=True)

        try:
            results_df = analizar_audio(
                audio_path=original_path,
                tf_embedding_model=tf_model_worker,
            )
            print(f"[Worker {pid}] ✅ Terminado: {file_name}", flush=True)

            if results_df is not None and not (isinstance(results_df, list) and len(results_df) == 0):
                results_map_for_this_chunk[original_path] = results_df
            else:
                results_map_for_this_chunk[original_path] = None

            if idx % 10 == 0:
                gc.collect()

            total_worker_audios += 1
            if total_worker_audios % 50 == 0:
                print(f"[Worker {pid}] CPU inference check OK (audios procesados: {total_worker_audios}).")

        except Exception as e:
            print(f"❌❌ [ERROR FATAL] Worker {pid} falló procesando {file_name}. Razón: {e}")
            results_map_for_this_chunk[original_path] = None

    return results_map_for_this_chunk


# ===================================================================
#  5. BLOQUE PRINCIPAL DE EJECUCIÓN (Esquema exacto TinamusDockerizado)
# ===================================================================
def run_realtime_mode():
    import threading
    from collections import deque
    import pyaudio

    if tf_model_worker is None or worker_models is None:
        raise RuntimeError("CPU model initialization failed; cannot start microphone capture.")

    audio = pyaudio.PyAudio()
    default_device_index = None
    try:
        default_device_index = int(audio.get_default_input_device_info()["index"])
    except (OSError, IOError, KeyError, TypeError, ValueError):
        pass

    input_devices = []
    for device_index in range(audio.get_device_count()):
        try:
            device_info = audio.get_device_info_by_index(device_index)
            max_channels = int(device_info.get("maxInputChannels", 0))
        except (OSError, IOError, KeyError, TypeError, ValueError):
            continue
        if max_channels > 0:
            input_devices.append((device_index, device_info, max_channels))

    if default_device_index is not None:
        input_devices.sort(key=lambda device: device[0] != default_device_index)

    stream = None
    device_index = None
    device_info = None
    selected_rate = None
    selected_channels = None
    attempted_devices = []
    for candidate_index, candidate_info, max_channels in input_devices:
        attempted_devices.append(f"{candidate_index} ({candidate_info.get('name', 'unknown')})")
        channel_options = (1, 2) if max_channels >= 2 else (1,)
        for candidate_rate in (SR, 44100, 48000):
            for channels in channel_options:
                try:
                    stream = audio.open(
                        format=pyaudio.paInt16,
                        channels=channels,
                        rate=candidate_rate,
                        input=True,
                        input_device_index=candidate_index,
                        frames_per_buffer=int(candidate_rate * 0.5),
                    )
                    device_index = candidate_index
                    device_info = candidate_info
                    selected_rate = candidate_rate
                    selected_channels = channels
                    break
                except Exception:
                    continue
            if stream is not None:
                break
        if stream is not None:
            break

    if stream is None:
        audio.terminate()
        available = ", ".join(attempted_devices) or "none"
        raise RuntimeError(
            "Could not open any microphone input device. "
            f"Available input devices: {available}."
        )

    buffer = deque(maxlen=100)  # up to 50 seconds of half-second chunks
    buffer_lock = threading.Lock()
    state = {"last_capture": 0.0, "error": None}
    stop_capture = threading.Event()
    chunk_frames = int(selected_rate * 0.5)

    def capture_loop():
        while not stop_capture.is_set():
            try:
                raw = stream.read(chunk_frames, exception_on_overflow=False)
                samples = np.frombuffer(raw, dtype=np.int16)
                if selected_channels == 2:
                    samples = samples.reshape(-1, 2).mean(axis=1)
                with buffer_lock:
                    buffer.append(samples.astype(np.float32) / 32768.0)
                    state["last_capture"] = time.monotonic()
            except Exception as exc:
                state["error"] = exc
                stop_capture.set()

    capture_thread = threading.Thread(target=capture_loop, daemon=True)
    capture_thread.start()
    print(
        f"Monitor activo - Live CPU analyzer listening on device {device_index} ({device_info.get('name')}) at {selected_rate} Hz. Press Ctrl+C to stop.",
        flush=True,
    )
    print(
        "Threat logic uses the newest 5-second window every 4 seconds; "
        "long-file temporal context is not applied.",
        flush=True,
    )

    try:
        with REALTIME_THREAT_CONFIG.open("r", encoding="utf-8") as config_file:
            threat_config = json.load(config_file)
        threats = threat_config.get("threats", {})
        for threat_label, rule in threats.items():
            if threat_label not in ALL13_NAMES:
                raise ValueError(f"Unknown v2 threat label in config: {threat_label}")
            if not 0.0 <= float(rule["threshold"]) <= 1.0 or int(rule["min_streak"]) < 1:
                raise ValueError(f"Invalid threshold/min_streak for {threat_label}")
    except Exception:
        stop_capture.set()
        stream.stop_stream()
        stream.close()
        audio.terminate()
        raise
    current_streaks = {label: 0 for label in threats}
    print(f"Threat rules loaded: {', '.join(sorted(threats)) or '(none)'}", flush=True)

    def save_threat_audio(label, waveform, input_rate):
        audio_32k = resample_poly(waveform, SR, input_rate).astype(np.float32)
        if len(audio_32k) < N_SAMPLES:
            audio_32k = np.pad(audio_32k, (0, N_SAMPLES - len(audio_32k)))
        else:
            audio_32k = audio_32k[:N_SAMPLES]

        REALTIME_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        required_bytes = audio_32k.size * 2 + 44 + REALTIME_MIN_EVIDENCE_FREE_BYTES
        if shutil.disk_usage(REALTIME_EVIDENCE_DIR).free < required_bytes:
            raise OSError("Evidence storage reserve reached; existing clips retained")

        from scipy.io.wavfile import write as wav_write
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_label = re.sub(r"[^A-Za-z0-9_-]+", "_", label)
        path = (REALTIME_EVIDENCE_DIR / f"AMENAZA_{safe_label}_{timestamp}_{uuid.uuid4().hex}.wav").resolve()
        audio_int16 = (np.clip(audio_32k, -1.0, 1.0) * 32767.0).astype(np.int16)
        wav_write(str(path), SR, audio_int16)
        return str(path)

    def send_to_monitor(payload):
        try:
            fd = os.open(str(REALTIME_PIPE_PATH), os.O_WRONLY | os.O_NONBLOCK)
        except FileNotFoundError:
            print(f"[EVENT_PENDING] Monitor FIFO not found: {REALTIME_PIPE_PATH}", flush=True)
            return False
        except OSError as exc:
            print(f"[EVENT_ERROR] Could not open monitor FIFO: {exc}", flush=True)
            return False
        try:
            os.write(fd, (json.dumps(payload) + "\n").encode("utf-8"))
            return True
        except OSError as exc:
            print(f"[EVENT_ERROR] Could not write to monitor FIFO: {exc}", flush=True)
            return False
        finally:
            os.close(fd)

    last_processed_capture = 0.0
    required_samples = int(selected_rate * WINDOW_SEC)
    try:
        while not stop_capture.is_set():
            if state["error"] is not None:
                raise RuntimeError(f"Microphone capture failed: {state['error']}")
            with buffer_lock:
                chunks = tuple(buffer)
                captured_at = state["last_capture"]
            if sum(len(chunk) for chunk in chunks) < required_samples:
                time.sleep(0.1)
                continue
            if last_processed_capture and captured_at - last_processed_capture < REALTIME_DETECTION_INTERVAL_SEC:
                time.sleep(0.1)
                continue

            audio_window = np.concatenate(chunks)[-required_samples:]
            input_rms = float(np.sqrt(np.mean(np.square(audio_window, dtype=np.float64))))
            input_peak = float(np.max(np.abs(audio_window)))
            now = datetime.now()
            if input_rms < REALTIME_MIN_AUDIO_RMS:
                for label in current_streaks:
                    current_streaks[label] = 0
                print(
                    f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] [NO_AUDIO] "
                    f"rms={input_rms:.6f} peak={input_peak:.6f}; threat streaks reset",
                    flush=True,
                )
                last_processed_capture = captured_at
                continue

            inference_started = time.monotonic()
            result = analizar_audio(
                "live_microphone",
                tf_model_worker,
                audio_waveform=audio_window,
                audio_sr=selected_rate,
            )
            inference_seconds = time.monotonic() - inference_started
            if isinstance(result, pd.DataFrame) and not result.empty:
                row = result.iloc[0]
                label = max(ALL13_NAMES, key=lambda name: float(row[name]))
                probability = float(row[label])
                advance = captured_at - last_processed_capture if last_processed_capture else 0.0
                status = "OK"
                if label in threats and probability >= float(threats[label]["threshold"]):
                    current_streaks[label] += 1
                    streak = current_streaks[label]
                    for other_label in current_streaks:
                        if other_label != label:
                            current_streaks[other_label] = 0
                    min_streak = int(threats[label]["min_streak"])
                    event_type = None
                    if streak == min_streak:
                        event_type = "THREAT"
                    elif streak in (min_streak * 3, min_streak * 6, min_streak * 9):
                        event_type = "CONTINUOUS"
                    status = f"streak={streak}"
                    if event_type is not None:
                        evidence_path = save_threat_audio(label, audio_window, selected_rate)
                        payload = {
                            "event": event_type,
                            "label": label,
                            "prob": round(probability, 4),
                            "file": evidence_path,
                            "time": now.isoformat(),
                        }
                        if event_type == "CONTINUOUS":
                            payload["streak"] = streak
                        delivered = send_to_monitor(payload)
                        status = f"{event_type} streak={streak} fifo={'sent' if delivered else 'unavailable'}"
                else:
                    for threat_label in current_streaks:
                        current_streaks[threat_label] = 0
                    if label in threats:
                        status = "below_threshold"
                    else:
                        status = "not_configured"
                print(
                    f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] "
                    f"{label}: {probability:.2%} | {status} | inference={inference_seconds:.2f}s "
                    f"audio_advance={advance:.2f}s "
                    f"input_rms={input_rms:.6f} input_peak={input_peak:.6f}",
                    flush=True,
                )
            else:
                print(
                    f"[LIVE_ERROR] No prediction returned; inference={inference_seconds:.2f}s "
                    f"input_rms={input_rms:.6f} input_peak={input_peak:.6f}",
                    flush=True,
                )
            last_processed_capture = captured_at
    except KeyboardInterrupt:
        print("Stopping live analyzer...", flush=True)
    finally:
        stop_capture.set()
        try:
            stream.stop_stream()
            stream.close()
        finally:
            audio.terminate()


def main():
    NOMBRE_MODELO = os.getenv("NOMBRE_MODELO", "Amenazas_V2")
    metadata_csv_path = os.getenv("METADATA_PATH", "datos_csv/metadata_amenazas_v2.csv")
    modelos_dir = os.getenv("MODELOS_DIR", "modelos")
    log_file_path = os.getenv("LOG_PATH", "processed_audios_amenazas_v2.txt")
    failed_log_path = os.getenv("FAILED_LOG_PATH", "failed_audios_amenazas_v2.txt")

    BASE_OUTPUT_FOLDER = os.getenv("OUTPUT_FOLDER", "/media/data02/Bioacoustics/Predicciones/")
    columna_de_rutas = os.getenv("COL_RUTA", "Ruta")
    columna_del_punto = os.getenv("COL_PUNTO", "PuntoMuestreo")

    NUM_WORKERS = max(1, int(os.getenv("NUM_WORKERS", 1)))
    BATCH_SIZE = int(os.getenv("BATCH_SIZE", 10))
    BARK_MULT = float(os.getenv("BARK_MULT", 1.60))
    LIMIT_FILES = int(os.getenv("LIMIT_FILES", 0))

    os.makedirs(BASE_OUTPUT_FOLDER, exist_ok=True)
    print(f"Los CSV individuales se guardarán en subcarpetas dentro de: {BASE_OUTPUT_FOLDER}")
    print(f"Usando el nombre de modelo: {NOMBRE_MODELO}")
    print(f"Carpeta de modelos: {modelos_dir} | BARK_MULT={BARK_MULT:.2f} | NUM_WORKERS={NUM_WORKERS}")

    # Validar existencia de todos los artefactos requeridos
    required_files = [
        "mn10_as_mAP_471.pt",
        "v7_sed_edge_best.pt",
        "v8_lowband_zoom_best.pt",
        "stage2_bark_cnn_best.pt",
        "edge_head_v9_1_real_da_int8.onnx",
        "stage2_moto_6way_int8.onnx",
        "stage2_6way_norm_and_protos.npz",
        "stage2_moto_refiner_int8.onnx",
        "norm_and_config_amenazas_v2.npz",
    ]
    missing = [f for f in required_files if not os.path.exists(os.path.join(modelos_dir, f))]
    if missing:
        print(f"❌ Error fatal: Faltan archivos en '{modelos_dir}': {missing}")
        return
    print(f" -> Modelo válido: {NOMBRE_MODELO} ({len(ALL13_NAMES)} clases: {sorted(ALL13_NAMES)})")

    processed_files = set()
    try:
        with open(log_file_path, 'r') as f:
            processed_files = {line.strip() for line in f if line.strip()}
    except FileNotFoundError:
        pass

    try:
        print(f"\nLeyendo metadatos de '{metadata_csv_path}'...")
        metadata_df = pd.read_csv(metadata_csv_path)

        required_cols = [columna_de_rutas, columna_del_punto]
        if not all(col in metadata_df.columns for col in required_cols):
            print(f"❌ Error fatal: El archivo '{metadata_csv_path}' debe contener las columnas: {required_cols}")
            return

        print("Creando índice de metadatos...")
        metadata_df_unique = metadata_df.drop_duplicates(subset=[columna_de_rutas])
        metadata_df_unique.set_index(columna_de_rutas, inplace=True)
        metadata_lookup = metadata_df_unique.to_dict('index')

        print("\n--- Revisando TODOS los audios del metadata ---")
        all_paths_in_metadata = metadata_df[columna_de_rutas].unique().tolist()

        all_paths_to_process = [
            p for p in all_paths_in_metadata
            if p not in processed_files and p and isinstance(p, str)
        ]

        if LIMIT_FILES > 0:
            all_paths_to_process = all_paths_to_process[:LIMIT_FILES]
            print(f"⚠️  LIMIT_FILES={LIMIT_FILES} activo (modo prueba).")

        if not all_paths_to_process:
            print("✅ No hay audios nuevos para procesar.")
            return

        total_paths = len(all_paths_to_process)
        print(f"➡️  Se procesarán {total_paths} audios nuevos.")

        with multiprocessing.Pool(
            processes=NUM_WORKERS,
            initializer=init_worker,
            initargs=(modelos_dir, BARK_MULT),
            maxtasksperchild=None,
        ) as pool:

            for i in tqdm(range(0, total_paths, BATCH_SIZE), desc="Procesando lotes"):
                current_batch_paths = all_paths_to_process[i : i + BATCH_SIZE]
                if not current_batch_paths:
                    continue

                chunk_size = math.ceil(len(current_batch_paths) / NUM_WORKERS)
                chunks = [
                    current_batch_paths[j : j + chunk_size]
                    for j in range(0, len(current_batch_paths), chunk_size)
                ]

                results_iterator = pool.map(process_chunk_task, chunks)
                processed_in_this_batch = []

                for chunk_results_map in results_iterator:
                    if not chunk_results_map:
                        continue

                    for audio_path, results_df in chunk_results_map.items():
                        if (
                            results_df is None
                            or (isinstance(results_df, list) and not results_df)
                            or (isinstance(results_df, pd.DataFrame) and results_df.empty)
                        ):
                            try:
                                with open(failed_log_path, "a") as f_err:
                                    f_err.write(f"{audio_path}\n")
                            except Exception:
                                pass
                            processed_in_this_batch.append(audio_path)
                            continue

                        try:
                            base_name = os.path.basename(audio_path)
                            name_without_ext = os.path.splitext(base_name)[0]
                            csv_name = f"{name_without_ext}_{NOMBRE_MODELO}.csv"
                            csv_name = re.sub(r'[^\w\.\-\[\]\s]', '_', csv_name)

                            meta = metadata_lookup.get(audio_path)
                            if meta and meta.get(columna_del_punto):
                                punto_str = str(meta.get(columna_del_punto))
                            else:
                                print(f"⚠️ No se encontró 'punto' para {audio_path}, guardando en 'Sin_Punto'.")
                                punto_str = "Sin_Punto"

                            final_output_folder = os.path.join(BASE_OUTPUT_FOLDER, punto_str)
                            os.makedirs(final_output_folder, exist_ok=True)
                            output_csv_path = os.path.join(final_output_folder, csv_name)

                            class_columns = [
                                col for col in results_df.columns
                                if col not in ['file', 'start_time', 'end_time']
                            ]
                            final_cols = ['file', 'start_time', 'end_time'] + sorted(class_columns)
                            final_df = results_df[final_cols]

                            final_df.to_csv(output_csv_path, index=False, float_format='%.4f')
                            processed_in_this_batch.append(audio_path)

                        except Exception as e:
                            print(f"❌ Error al guardar CSV para {audio_path}: {e}")

                if processed_in_this_batch:
                    with open(log_file_path, 'a') as f:
                        for path in processed_in_this_batch:
                            f.write(f"{path}\n")

        print(f"✅ Procesamiento de {total_paths} archivos finalizado.")
        print("\n🎉 ¡Proceso finalizado con éxito para todos los archivos!")

    except Exception as e:
        print(f"\n❌ Ocurrió un error inesperado: {e}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--realtime", action="store_true", help="run live microphone predictions")
    parser.add_argument("--models-dir", default=os.getenv("MODELOS_DIR", "modelos"))
    parser.add_argument("--bark-mult", type=float, default=float(os.getenv("BARK_MULT", "1.60")))
    args = parser.parse_args()
    if args.realtime:
        init_worker(args.models_dir, args.bark_mult)
        run_realtime_mode()
    else:
        multiprocessing.set_start_method('spawn', force=True)
        main()

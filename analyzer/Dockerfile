FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NUMBA_CACHE_DIR=/tmp/numba_cache \
    MPLCONFIGDIR=/tmp/matplotlib \
    TF_CPP_MIN_LOG_LEVEL=3 \
    TF_XLA_FLAGS=--tf_xla_enable_xla_devices=false \
    OMP_NUM_THREADS=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    python3-dev \
    libsndfile1 \
    ffmpeg \
    libgomp1 \
    libasound2-dev \
    portaudio19-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements_frozen.txt .

RUN pip install --no-cache-dir --upgrade pip wheel && \
    pip install --no-cache-dir "setuptools<70" && \
    pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch torchaudio torchvision && \
    pip install --no-cache-dir -r requirements_frozen.txt && \
    pip install --no-cache-dir torchcodec soundfile onnxruntime kagglehub

ENV KAGGLEHUB_CACHE=/opt/kagglehub_cache
RUN mkdir -p /opt/kagglehub_cache && chmod -R 777 /opt/kagglehub_cache && \
    python3 -c "import kagglehub; p=kagglehub.model_download('google/bird-vocalization-classifier/tensorFlow2/perch_v2_cpu'); print('Perch2 cached at:', p)" && \
    chmod -R 777 /opt/kagglehub_cache

COPY . .
RUN chmod -R 777 /app && \
    mkdir -p /tmp/numba_cache /tmp/matplotlib && chmod -R 777 /tmp/numba_cache /tmp/matplotlib

ENTRYPOINT ["python3", "main_gpu.py"]
CMD ["--realtime"]

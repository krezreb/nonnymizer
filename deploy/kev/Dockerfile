# Kev System One server on an NVIDIA GPU. Mirrors the image in Kev's own skills/kev-deploy/scripts/kev_serve.py,
# pinned to the kev-1.0 release.
FROM python:3.13-slim

# git: install kev from GitHub. gcc/libc6-dev: Triton compiles a small launcher stub at runtime.
RUN apt-get update && apt-get install -y --no-install-recommends git gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

ARG KEV_REF=6b719c3c3f367295f6ef336f4f751cf5ff970abc
RUN uv pip install --system --no-cache "kev[serve] @ git+https://github.com/jaredpalmer/kev.git@${KEV_REF}" \
    && uv pip install --system --no-cache "flash-linear-attention==0.5.2" "triton>=3.7.1"

ENV HF_HOME=/hf \
    TRITON_CACHE_DIR=/hf/triton-cache \
    HF_HUB_DISABLE_PROGRESS_BARS=1 \
    TOKENIZERS_PARALLELISM=false \
    PYTHONUNBUFFERED=1

EXPOSE 8009
CMD ["sh", "-c", "exec python -m kev.serve --run \"$KEV_RUN\" --host 0.0.0.0 --port 8009"]

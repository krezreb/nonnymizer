# nonny explorer: the web UI, the Python engine and spaCy NER models. Built by compose.yaml at the repository root.
FROM node:24-slim AS ui
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/index.html web/vite.config.js ./
COPY web/src src
RUN npm run build

FROM python:3.13-slim
# NER_MODELS: spaCy models, space separated. A transformer model (_trf) brings the CPU build of torch.
ARG NER_MODELS=en_core_web_md
ARG NER_MODEL_VERSION=3.8.0
# Dependencies first (as in pyproject.toml, with the ner extra), so a code change does not reinstall them.
RUN case "$NER_MODELS" in *_trf*) pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu;; esac \
    && pip install --no-cache-dir "google-re2>=1.1" "pyyaml>=6" "spacy>=3.8,<3.9" \
    && for m in $NER_MODELS; do pip install --no-cache-dir \
       "https://github.com/explosion/spacy-models/releases/download/$m-$NER_MODEL_VERSION/$m-$NER_MODEL_VERSION-py3-none-any.whl" || exit 1; done
WORKDIR /app
COPY nonnymizer nonnymizer
COPY web/server.py web/server.py
COPY --from=ui /web/dist web/dist
ENV PYTHONUNBUFFERED=1
EXPOSE 8765
# 0.0.0.0 inside the container; compose.yaml publishes the port on the host's localhost only.
CMD ["python", "web/server.py", "--host", "0.0.0.0"]

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KIMI_WORKSPACE_ROOT=/workspace \
    KIMI_DATABASE_PATH=/data/kimi.db \
    KIMI_GITHUB_SYNC_ROOT=/sync

WORKDIR /app
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt
COPY kimi ./kimi
RUN useradd --create-home --uid 10001 kimi && mkdir -p /data /workspace /sync \
    && chown -R kimi:kimi /data /workspace /sync
USER 10001
EXPOSE 8000
CMD ["sh", "-c", "uvicorn kimi.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

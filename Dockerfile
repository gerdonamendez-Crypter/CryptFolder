FROM python:3.13-slim

LABEL org.opencontainers.image.title="DataVault"
LABEL org.opencontainers.image.description="Streaming authenticated encryption for files and folders"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY datavault ./datavault

RUN pip install --no-cache-dir . && useradd --create-home vaultuser
USER vaultuser
WORKDIR /data

ENTRYPOINT ["datavault"]
CMD ["--help"]

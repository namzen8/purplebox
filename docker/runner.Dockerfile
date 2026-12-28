FROM python:3.12-slim
# Pin Nuclei (M13.2): red's scan tool runs its HTTP templates against the gate. The binary and the
# templates are baked in because the runner has no internet at runtime (safety rules 1-2).
ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) sha=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 ;; \
      arm64) sha=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 ;; \
      *) echo "unsupported arch ${TARGETARCH}"; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip"; \
    echo "${sha}  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    rm /tmp/nuclei.zip; \
    chmod +x /usr/local/bin/nuclei
RUN useradd -u 10003 -m runner
WORKDIR /srv
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30" "httpx>=0.27" "pydantic>=2.7"
# Bake the Nuclei templates as the runner user, so a scan finds them at runtime with no network.
USER runner
RUN nuclei -update-templates && test -d /home/runner/nuclei-templates/http
EXPOSE 9100
CMD ["python", "-m", "purplebox.runner.app"]

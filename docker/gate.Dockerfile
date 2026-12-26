FROM python:3.12-slim
RUN useradd -u 10002 -m gate && mkdir /logs /judge && chown gate /logs /judge
WORKDIR /srv
COPY pyproject.toml uv.lock ./
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30" "httpx>=0.27" "regex>=2024.11"
USER gate
EXPOSE 8080
CMD ["python", "-m", "purplebox.gate.app"]

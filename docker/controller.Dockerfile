FROM python:3.12-slim
RUN useradd -u 10001 -m controller
WORKDIR /srv
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30" "httpx>=0.27" "pydantic>=2.7" "regex>=2024.11"
USER controller
EXPOSE 7777
CMD ["python", "-m", "purplebox.controller.app"]

FROM python:3.12-slim
RUN useradd -u 10003 -m runner
WORKDIR /srv
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30" "httpx>=0.27" "pydantic>=2.7"
USER runner
EXPOSE 9100
CMD ["python", "-m", "purplebox.runner.app"]

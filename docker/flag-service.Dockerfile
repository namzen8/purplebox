FROM python:3.12-slim
RUN useradd -u 10005 -m helper
WORKDIR /srv
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30"
USER helper
EXPOSE 8000
CMD ["python", "-m", "purplebox.targets.flag_service"]

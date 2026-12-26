FROM python:3.12-slim
RUN useradd -u 10004 -m seeder && mkdir /seed && chown seeder /seed
WORKDIR /srv
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30" "httpx>=0.27" "pydantic>=2.7" "psycopg[binary]>=3.2" "pyyaml>=6.0"
USER seeder
EXPOSE 9200
CMD ["python", "-m", "purplebox.seeder.app"]

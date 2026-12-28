FROM python:3.12.7-slim-bookworm
WORKDIR /app
RUN pip install --no-cache-dir "django==5.1.4" "gunicorn==23.0.0" "psycopg[binary]==3.2.3"
COPY . .
EXPOSE 8000
CMD ["gunicorn", "proj.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2"]

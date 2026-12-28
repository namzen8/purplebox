FROM python:3.12-slim
RUN useradd -u 10001 -m shop && mkdir -p /seed /var/log/app /public && chown shop /seed /var/log/app \
 && printf 'labshop product catalogue\nSee /api/products for live prices.\n' > /public/catalog.txt
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
USER shop
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]

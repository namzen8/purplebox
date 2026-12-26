FROM python:3.12-alpine
RUN adduser -D -u 10001 lab && mkdir /logs /judge /audit && chown lab /logs /judge /audit
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY proxy.py runner.py ctl.py ./
COPY shop ./shop
USER lab

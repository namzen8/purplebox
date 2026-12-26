FROM python:3.12-alpine
RUN adduser -D -u 10001 lab && mkdir /logs /judge /audit /runs && chown lab /logs /judge /audit /runs
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY proxy.py runner.py ctl.py models.py red.py blue.py traffic.py match.py score.py replay.py reference_blues.py ./
COPY prompts ./prompts
COPY shop ./shop
USER lab

FROM python:3.12-slim
# uid 10004: distinct from controller/gate/runner/seeder. /trafficlog is created and owned here so the
# empty named volume inherits that ownership and the (non-root) traffic user can write its records,
# while the controller reads them (the 0644 default keeps them readable to another uid).
RUN useradd -u 10004 -m traffic && mkdir -p /trafficlog && chown traffic /trafficlog
WORKDIR /srv
COPY purplebox ./purplebox
RUN pip install --no-cache-dir "httpx>=0.27" "pydantic>=2.7" "pyyaml>=6"
USER traffic
# The poller watches /trafficjobs for a job the controller writes (M6.6) and runs the benign loop. With
# no job it stays idle, so the host path (compose exec -T traffic python -m purplebox.traffic.runner with
# a config on stdin) still works unchanged. One image serves any target; the config carries the profile.
CMD ["python", "-m", "purplebox.traffic.poll"]

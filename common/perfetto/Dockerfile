# The Perfetto UI on the local computer: `rea-suite perfetto view` builds this image and runs it with
# the UI (tools.yml `perfetto-ui`) and one trace mounted read-only, published on 127.0.0.1 only.
# The server is the suite's own (common/rea_suite/perfetto_serve.py, the standard library only), the
# same one `rea-suite perfetto view --local` runs without Docker. Build context: common/rea_suite.
# The base image is pinned by digest (python 3.13 on Alpine, the suite's .python-version).
FROM python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5
COPY perfetto_serve.py /srv/perfetto_serve.py
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["python", "-I", "/srv/perfetto_serve.py", "--ui", "/ui", "--bind", "0.0.0.0", "--port", "8080"]

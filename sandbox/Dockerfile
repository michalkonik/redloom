FROM python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python -m venv /opt/poc && /opt/poc/bin/pip install --no-cache-dir httpx==0.28.1 h2==4.3.0 PyJWT==2.10.1 cryptography==46.0.3
COPY harness/tools/_poc_worker.py /opt/worker.py
COPY harness/tools/poc_client.py /opt/poc_client.py
USER 65534:65534
WORKDIR /scratch
ENTRYPOINT ["/opt/poc/bin/python", "-I", "/opt/worker.py"]

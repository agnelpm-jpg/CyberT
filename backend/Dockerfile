FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CYBERT_CONTAINER=1 \
    CYBERT_HOME=/cybert_data \
    HOME=/cybert_data \
    PYTHONPATH=/app

LABEL cybert.probe_version="max-probe-v1"

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends git nmap \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY . /app

RUN groupadd -g 10001 cybert \
    && useradd -u 10001 -g cybert -d /cybert_data -s /usr/sbin/nologin cybert \
    && mkdir -p /cybert_data /cybert_reports \
    && chown -R cybert:cybert /app /cybert_data /cybert_reports

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"]

CMD ["python", "scripts/docker_api_entrypoint.py"]

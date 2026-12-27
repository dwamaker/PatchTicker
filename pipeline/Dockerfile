# The Fetcher (and the Processor, the Summarizer and the Publisher, the same image with another command). Built from the repository's root:
#   docker build -f pipeline/Dockerfile -t patchticker-fetcher .
# Settings, the store and the log live in /data, a folder of the host; keys come from the environment, never the image.
FROM python:3.13-slim

WORKDIR /app
COPY pipeline/requirements.txt pipeline/requirements.txt
RUN pip install --no-cache-dir -r pipeline/requirements.txt
COPY pipeline/ pipeline/

USER nobody
ENV PYTHONUNBUFFERED=1
CMD ["python", "-m", "pipeline", "/data/settings.toml"]

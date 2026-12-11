FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --uid 10002 --create-home --shell /usr/sbin/nologin platform_svc
WORKDIR /srv/platform
COPY server.py .

USER platform_svc
EXPOSE 8090
CMD ["python3", "server.py"]

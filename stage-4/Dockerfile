FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/app/data

WORKDIR /app

COPY exposure /app/exposure
RUN mkdir -p /app/data

EXPOSE 8080

CMD ["python", "-m", "exposure.main"]

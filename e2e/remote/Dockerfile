FROM python:3.12-alpine
ENV PYTHONUNBUFFERED=1
RUN apk add --no-cache openssl
WORKDIR /app
COPY remote.py .
CMD ["python3", "remote.py"]

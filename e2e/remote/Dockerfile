FROM python:3.12-alpine
RUN apk add --no-cache openssl
WORKDIR /app
COPY remote.py .
CMD ["python3", "remote.py"]

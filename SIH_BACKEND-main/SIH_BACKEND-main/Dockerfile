FROM python:3.11-slim

# Tesseract is the actual OCR engine (a compiled binary), completely
# separate from the `pytesseract` Python package in requirements.txt.
# pytesseract only calls out to this program -- without it installed at
# the OS level, every OCR call fails with "tesseract is not installed or
# it's not in your PATH", no matter what's in requirements.txt.
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Cloud platforms (Railway, Render, etc.) assign the port dynamically via
# the $PORT environment variable at container start -- hardcoding a port
# number here would break the moment the platform assigns a different one.
CMD uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}

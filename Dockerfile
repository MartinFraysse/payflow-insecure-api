# ---------- Stage 1 : builder (temporary, never shipped) ----------
# Same Python version as the Distroless debian13 runtime (3.13)
FROM python:3.13-slim-trixie AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/deps -r requirements.txt

# ---------- Stage 2 : minimal runtime ----------
# Distroless: no shell, no apt, no curl/wget/nc/vim. Tag nonroot = UID 65532
FROM gcr.io/distroless/python3-debian13:nonroot
WORKDIR /app
ENV PYTHONPATH=/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=builder /deps /deps
COPY app ./app
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

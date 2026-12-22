# NOTE: base image and layout are intentionally a bit dated/loose so the
# container-scanning stage (Trivy) has real OS/config findings to surface.
FROM python:3.9-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

EXPOSE 5000
CMD ["python", "app.py"]

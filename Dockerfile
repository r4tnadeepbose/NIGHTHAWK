FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    NIGHTHAWK_NO_BROWSER=1 \
    PORT=8000

# Install Nmap and basic runtime deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    iproute2 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy project
COPY . /app

EXPOSE 8000

# Default: run Nighthawk v5 web mode (works in Docker).
# For local desktop GUI use: python "nighthawk_app  v5/run.py"
CMD ["python", "web_run.py", "8000"]
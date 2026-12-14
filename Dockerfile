FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py password_forge.py pdf_recover.py pdf_auditor.py pdf_encryptor.py wordlist_bridge.py smart_patterns.py destroyer_tui.py pdf_cracker.py ./
COPY destroyer.cfg ./
COPY destroyer ./destroyer
COPY profiles ./profiles

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]

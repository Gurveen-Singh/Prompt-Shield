FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[api]"
RUN useradd -m app
USER app
EXPOSE 8000
CMD ["uvicorn", "promptshield.api:app", "--host", "0.0.0.0", "--port", "8000"]

FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
# Experimental ML detection: docker build --build-arg ML=1 -t promptshield:ml .
ARG ML=0
ENV PROMPTSHIELD_ML=$ML PROMPTSHIELD_MODEL_DIR=/opt/promptshield-model
RUN if [ "$ML" = "1" ]; then \
      pip install --no-cache-dir ".[api,ml]" && python -m promptshield.model; \
    else \
      pip install --no-cache-dir ".[api]"; \
    fi
RUN useradd -m app
USER app
EXPOSE 8000
CMD ["uvicorn", "promptshield.api:app", "--host", "0.0.0.0", "--port", "8000"]

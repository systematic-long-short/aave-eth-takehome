FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /aavebench
COPY requirements.txt pyproject.toml ./
COPY src ./src
RUN pip install -r requirements.txt && pip install -e .
COPY replay.py README.md EVALUATION.md ./
COPY scripts ./scripts
COPY examples ./examples
COPY model_submissions ./model_submissions
COPY tests ./tests

RUN useradd -m evaluator
USER evaluator

ENTRYPOINT ["python", "scripts/run_official_evaluation.py"]

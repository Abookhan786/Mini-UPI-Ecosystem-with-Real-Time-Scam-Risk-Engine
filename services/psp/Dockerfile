FROM python:3.13-slim

WORKDIR /app

COPY services/psp/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY services/psp/app /app/app

ENV PYTHONPATH=/app

RUN python -c "from app.risk.ml import train_and_save_model; train_and_save_model()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM python:3.12.8-slim
RUN useradd --create-home --uid 10001 orders
WORKDIR /srv/order-service
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
USER orders
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM python:latest

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

# Synthetic non-working test value for secret scanner verification.
ENV APP_API_KEY=AKIA0000000000DUMMY1

EXPOSE 5432 8000
CMD ["python", "app.py"]

FROM python:3.13-slim
RUN pip install --no-cache-dir paho-mqtt==2.1.0
COPY mqtt_bridge.py test_bridge.py /app/
WORKDIR /app
ENV PYTHONUNBUFFERED=1
CMD ["python", "mqtt_bridge.py"]

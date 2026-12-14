FROM python:3.12-alpine
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
 && adduser -D -u 10001 honey && mkdir /data && chown honey:honey /data
COPY honeypot.py /app/honeypot.py
USER honey
ENV HONEY_DATA_DIR=/data HONEY_PORT=8080 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["python", "/app/honeypot.py"]
CMD ["serve"]

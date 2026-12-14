FROM python:3.12-alpine
# WORKDIR creates /app as 755 first; --chmod makes the files readable by the
# non-root user even when the build machine's checkout is 600 (restrictive umask).
WORKDIR /app
COPY --chmod=644 requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
 && adduser -D -u 10001 honey && mkdir /data && chown honey:honey /data
COPY --chmod=644 honeypot.py /app/honeypot.py
USER honey
ENV HONEY_DATA_DIR=/data HONEY_PORT=8080 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["python", "/app/honeypot.py"]
CMD ["serve"]

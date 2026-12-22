FROM docker.io/library/python@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2
WORKDIR /app
COPY gate.py worker.py ./
COPY fixtures/ fixtures/
RUN mkdir /canary /reports && printf 'synthetic-only\n' > /canary/state && chown 10001:10001 /canary/state /reports && chmod 600 /canary/state
USER 10001:10001
CMD ["python", "-B", "worker.py", "safe"]

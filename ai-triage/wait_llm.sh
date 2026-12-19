#!/bin/bash
# wait up to 5 minutes for the local LLM server to answer, then start the engine either way
for i in $(seq 1 60); do
  curl -sf -m 3 http://127.0.0.1:8080/v1/models > /dev/null && exit 0
  sleep 5
done
exit 0

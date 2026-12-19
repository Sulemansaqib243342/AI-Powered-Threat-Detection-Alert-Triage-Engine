#!/bin/bash
# wait up to 5 minutes for DNS (boot-time catch-up runs fail otherwise)
for i in $(seq 1 30); do
  getent hosts threatfox-api.abuse.ch > /dev/null && exit 0
  sleep 10
done
exit 1

#!/bin/bash
set -e

# Health check script for monitoring systems
# Usage: ./health-check.sh [URL]

SERVER_PORT="${SERVER_PORT:-3001}"
URL="${1:-http://localhost:${SERVER_PORT}}"
TIMEOUT="${HEALTH_CHECK_TIMEOUT:-10}"
MAX_RETRIES="${HEALTH_CHECK_MAX_RETRIES:-3}"
RETRY_DELAY="${HEALTH_CHECK_RETRY_DELAY:-2}"

if ! [[ "$MAX_RETRIES" =~ ^[1-9][0-9]*$ ]]; then
    echo "❌ HEALTH_CHECK_MAX_RETRIES must be a positive integer (got: '$MAX_RETRIES')" >&2
    exit 1
fi

echo "Checking health of Catbird MLS Server at $URL..."

for i in $(seq 1 "$MAX_RETRIES"); do
    echo "Attempt $i/$MAX_RETRIES..."
    
    # Liveness check
    if ! curl -sf --max-time "$TIMEOUT" "$URL/health/live" > /dev/null 2>&1; then
        echo "⚠ Liveness check failed"
        if [ "$i" -eq "$MAX_RETRIES" ]; then
            echo "❌ Server is not alive after $MAX_RETRIES attempts"
            exit 1
        fi
        sleep "$RETRY_DELAY"
        continue
    fi
    echo "✓ Liveness check passed"
    
    # Readiness check
    if ! curl -sf --max-time "$TIMEOUT" "$URL/health/ready" > /dev/null 2>&1; then
        echo "⚠ Readiness check failed"
        if [ "$i" -eq "$MAX_RETRIES" ]; then
            echo "❌ Server is not ready after $MAX_RETRIES attempts"
            exit 2
        fi
        sleep "$RETRY_DELAY"
        continue
    fi
    echo "✓ Readiness check passed"
    
    # Detailed health check
    if ! HEALTH_RESPONSE=$(curl -sf --max-time "$TIMEOUT" "$URL/health" 2>&1); then
        echo "⚠ Health endpoint failed"
        if [ "$i" -eq "$MAX_RETRIES" ]; then
            echo "❌ Health check failed after $MAX_RETRIES attempts"
            exit 3
        fi
        sleep "$RETRY_DELAY"
        continue
    fi
    
    echo "✓ Health check passed"
    echo ""
    echo "Health Status:"
    echo "$HEALTH_RESPONSE" | jq . 2>/dev/null || echo "$HEALTH_RESPONSE"
    
    exit 0
done

echo "❌ Health check failed after $MAX_RETRIES attempts"
exit 1

'use strict';

// =============================================================================
// health.controller.js  —  /health/live and /health/ready endpoints.
// -----------------------------------------------------------------------------
// Two different concepts (Kubernetes terminology):
//
//   LIVENESS  (/health/live)
//     "Is the process still alive?"
//     Cheap, no dependencies. If this fails, k8s restarts the pod.
//     Used by livenessProbe.
//
//   READINESS (/health/ready)
//     "Am I able to serve traffic right now?"
//     Checks downstream deps (MySQL, Redis). If any are down, return 503
//     and k8s will REMOVE us from the service's load balancer until we
//     report healthy again. This prevents serving 500s from a pod that
//     temporarily lost its DB connection.
//     Used by readinessProbe.
//
// Why split them?
//   If liveness checks the DB and the DB has a 10s blip, k8s restarts the
//   process — making the recovery longer. Liveness should only fail when
//   the process truly cannot recover (deadlock, OOM). Readiness handles
//   transient dep issues without forcing a restart.
// =============================================================================

const db = require('../db/pool');
const redis = require('../db/redis');

/** Liveness — cheapest possible "I am alive". */
async function live(_req, res) {
  res.json({ status: 'ok' });
}

/**
 * Readiness — pings DB and Redis in parallel. If either is down → 503.
 * The body shape lets ops dashboards know WHICH dep is sick.
 */
async function ready(_req, res) {
  // Promise.all so the two pings happen concurrently — about 2x faster than
  // doing them in sequence when both are healthy.
  const [dbOk, redisOk] = await Promise.all([db.ping(), redis.ping()]);
  const ok = dbOk && redisOk;
  res.status(ok ? 200 : 503).json({
    status: ok ? 'ok' : 'degraded',
    components: {
      db: { status: dbOk ? 'up' : 'down' },
      redis: { status: redisOk ? 'up' : 'down' },
    },
  });
}

module.exports = { live, ready };

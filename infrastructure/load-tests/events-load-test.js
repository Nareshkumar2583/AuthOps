import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '15s', target: 10 },
    { duration: '30s', target: 25 },
    { duration: '15s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500'],
  },
};

const BASE_URL = __ENV.AUTHOPS_BASE_URL || 'http://localhost:8081';

export default function () {
  const isFailure = Math.random() < 0.3;
  const payload = JSON.stringify({
    eventType: isFailure ? 'LOGIN_ERROR' : 'LOGIN',
    status: isFailure ? 'FAILURE' : 'SUCCESS',
    realm: 'authops',
    username: `loaduser-${__VU}`,
    userId: `uid-${__VU}`,
    ipAddress: `10.0.0.${(__VU % 200) + 1}`,
    error: isFailure ? 'invalid_user_credentials' : null,
    timestamp: new Date().toISOString(),
  });

  const res = http.post(`${BASE_URL}/api/v1/events`, payload, {
    headers: { 'Content-Type': 'application/json' },
  });

  check(res, {
    'status is 202': (r) => r.status === 202,
  });

  sleep(0.1);
}

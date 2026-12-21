import http from "k6/http";
import { check } from "k6";

const BASE_URL = __ENV.GATEWAY_URL || "http://127.0.0.1:8000";
const API_KEY = __ENV.GATEWAY_API_KEY || "tgw_live_demo0001_localdevonly";
const SCENARIO = __ENV.SCENARIO || "smoke";

const SCENARIOS = {
  smoke: {
    executor: "constant-arrival-rate",
    rate: 50,
    timeUnit: "1s",
    duration: "30s",
    preAllocatedVUs: 20,
    maxVUs: 60,
  },
  load: {
    executor: "constant-arrival-rate",
    rate: 200,
    timeUnit: "1s",
    duration: "2m",
    preAllocatedVUs: 60,
    maxVUs: 200,
  },
  peak: {
    executor: "constant-arrival-rate",
    rate: 500,
    timeUnit: "1s",
    duration: "1m",
    preAllocatedVUs: 120,
    maxVUs: 400,
  },
  soak: {
    executor: "constant-arrival-rate",
    rate: 100,
    timeUnit: "1s",
    duration: "30m",
    preAllocatedVUs: 40,
    maxVUs: 120,
  },
};

export const options = {
  scenarios: {
    active: SCENARIOS[SCENARIO] || SCENARIOS.smoke,
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<50", "p(99)<120"],
  },
};

const PAYLOAD = JSON.stringify({
  model: "auto",
  messages: [
    {
      role: "user",
      content: "Summarize Thailand PDPA data minimization controls for customer support chat.",
    },
  ],
  max_tokens: 180,
});

const PARAMS = {
  headers: {
    "Content-Type": "application/json",
    Authorization: `Bearer ${API_KEY}`,
  },
  timeout: "5s",
};

export default function () {
  const res = http.post(`${BASE_URL}/v1/chat/completions`, PAYLOAD, PARAMS);
  check(res, {
    "status is 200": (r) => r.status === 200,
    "governance action present": (r) => {
      try {
        const body = JSON.parse(r.body);
        return Boolean(body && body.governance && body.governance.action);
      } catch (_) {
        return false;
      }
    },
  });
}

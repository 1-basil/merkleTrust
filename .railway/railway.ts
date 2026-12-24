// Railway project for the MerkleTrust API. Preview: railway config plan. Apply: railway config apply.
// Values are set on the service, not here: see docs/ARCHITECTURE.md section 11. Applying this file
// deletes any variable it does not name, so list every new one below as preserve().
import { defineRailway, preserve, project, service, volume } from "railway/iac";

export default defineRailway(() => {
  const data = volume("data", { sizeMB: 500, region: "sfo" });

  const api = service("api", {
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    healthcheck: "/api/v1/health",
    healthcheckTimeout: 60,
    replicas: 1, // SQLite, and in-memory queue, rate limits and append lock
    deploy: { sleepApplication: true, restartPolicyType: "ON_FAILURE", restartPolicyMaxRetries: 5 }, // the free plan sleeps idle services
    env: {
      MERKLETRUST_SIGNING_KEY_PEM: preserve(),
      MERKLETRUST_CORS_ORIGINS: preserve(),
      MERKLETRUST_GUEST_USERNAME: preserve(),
      MERKLETRUST_GUEST_PASSWORD: preserve(),
      MERKLETRUST_BOOTSTRAP_ADMIN_USERNAME: preserve(),
      MERKLETRUST_BOOTSTRAP_ADMIN_PASSWORD: preserve(),
    },
    volumeMounts: { "/data": data },
  });

  return project("merkletrust", { resources: [api, data] });
});

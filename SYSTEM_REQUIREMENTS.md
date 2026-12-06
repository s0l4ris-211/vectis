# System Requirements

## Host machine (for running the platform via Docker)

| Component | Minimum | Recommended (enterprise/team use) |
|---|---|---|
| CPU | 2 vCPU | 4+ vCPU |
| RAM | 4 GB | 8-16 GB |
| Disk | 20 GB free | 50+ GB free (findings/evidence grow over time) |
| OS | Any Linux with Docker Engine 24+, or Windows/macOS with Docker Desktop | Linux server (Ubuntu 22.04/24.04 LTS or RHEL 8/9) |
| Docker | Docker Engine 24.x+ and Docker Compose v2 (`docker compose`, not the old `docker-compose` v1) | same |
| Network | Only needs to reach: (a) the API targets you're testing, (b) your internal DefectDojo/Git servers if integrating - see "Offline / air-gapped deployment" below | Isolated VLAN/segment with controlled egress, per your bank's network segmentation policy |

Resource usage scales with concurrency: the `deep`/`all` scan modes run modules across every endpoint and can be CPU/network-bound rather than memory-bound. For a target with 100-200 endpoints, expect a `deep` scan to take several minutes depending on target latency.

## Build machine (only needed once, or whenever you rebuild images)

Building the Docker images requires internet access to pull base images and packages:
- Python packages from PyPI (backend)
- Node packages from the npm registry (frontend build stage)
- Base images from Docker Hub: `python:3.12-slim`, `node:20-alpine`, `nginx:1.27-alpine`, `postgres:16-alpine`

If your bank's policy prohibits any internet access on the same host that will run the platform, build on a separate connected machine (or a build server with an approved outbound allow-list to PyPI/npm/Docker Hub, or your internal package mirrors) and transfer the resulting images into the offline environment - see `README.md`.

## Browser (for using the web GUI)

Any current version of Chrome, Firefox, or Edge. No browser plugins or extensions required.

## Ports (default docker-compose.yml)

| Service | Port | Notes |
|---|---|---|
| Frontend (web GUI) | 8080 | Change the left-hand side in `docker-compose.yml` (`"8080:80"`) if this conflicts with something on your host |
| Backend API | 8000 | Only needs to be reachable by the frontend container and by CLI tooling; you can remove this port mapping entirely and rely solely on the frontend's `/api` reverse proxy if you don't need direct API access |
| PostgreSQL | not exposed by default | Internal to the Docker network only |

## Credentials to change before first production use

`docker-compose.yml` ships with placeholder values you must override (via a `.env` file next to `docker-compose.yml`, or by editing the compose file directly) before deploying against real systems:

- `POSTGRES_PASSWORD`
- `JWT_SECRET`
- `ADMIN_EMAIL` / `ADMIN_PASSWORD` (the tool's own first-login admin account)

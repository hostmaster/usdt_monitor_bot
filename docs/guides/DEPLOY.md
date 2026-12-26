# Deployment Guide

This guide provides detailed instructions for deploying the USDT Monitor Bot using Docker.

## Prerequisites

- Docker and Docker Compose installed on your system
- A Telegram Bot Token (from [@BotFather](https://t.me/BotFather))
- An Etherscan API Key (from [Etherscan](https://etherscan.io/apis))

## Environment Setup

1. Create a `.env` file in the project root with the following content:

```sh
# .env
# Required
TELEGRAM_BOT_TOKEN=your_telegram_bot_token_here
ETHERSCAN_API_KEY=your_etherscan_api_key_here

# Optional: Blockscout fallback (get a key at https://dev.blockscout.com/)
# BLOCKSCOUT_API_KEY=your_blockscout_api_key_here
```

Replace the placeholder values with your actual API keys. Set `BLOCKSCOUT_API_KEY` to enable the [hosted Blockscout API](https://docs.blockscout.com/devs/blockscout-api-responses-and-routes) on Ethereum mainnet.

## Docker Deployment

### Option 1: Using Docker Compose (Recommended)

1. Use Docker Compose 2.24 or newer. Run `task run` in the foreground or build and start in the background:

```bash
docker build --build-arg PYTHON_VERSION="$(cat .python-version)" -t ghcr.io/hostmaster/usdt_monitor_bot:local .
docker compose up -d
```

This will:

- Build the Docker image using the Dockerfile
- Create the `telegram-bot` service
- Start the bot in the background
- Mount the data volume to persist the database

2. Check the logs to ensure the bot is running correctly:

```bash
docker compose logs -f
```

3. To stop the bot:

```bash
docker compose down
```

### Option 2: Manual Docker Deployment

1. Build the Docker image:

```bash
docker build --build-arg PYTHON_VERSION="$(tr -d '[:space:]' < .python-version)" -t usdt-monitor-bot .
```

2. Run the container:

```bash
docker run -d \
  --name usdt_monitor_bot \
  --restart unless-stopped \
  --env-file .env \
  -v usdt_monitor_bot_data:/app/data \
  usdt-monitor-bot
```

3. Check the logs:

```bash
docker logs -f usdt_monitor_bot
```

4. To stop the container:

```bash
docker stop usdt_monitor_bot
docker rm usdt_monitor_bot
```

### Option 3: Doco-CD with SOPS

On deployment-related pushes to main, GitHub Actions publishes the GHCR
image with tag `v1.<workflow run number>.<attempt>`. It then pushes the
matching Git tag on the source commit and updates the generated `deploy`
branch atomically. That branch contains `release.env`, which pins the
image in `docker-compose.yml`. Allow Actions to write packages,
release tags and the deploy branch. Keep manual changes on main.

The [Ansible playbook](../../infra/README.md) checks the existing read-only
age key and poll file mounts and manages the polling entry in step 4.
Complete the backup and cutover checks in step 3 before applying it.

1. The repository contains [SOPS](https://doco.cd/latest/Advanced/Encryption/)
   ciphertext in `secrets.enc.env` and both public age recipients in
   `.sops.yaml`. Keep the local identity in your user-level SOPS setup and
   the deployment identity encrypted locally as described in the
   [Ansible guide](../../infra/README.md). To rotate credentials from a local
   bot-only `.env`, run

   ```sh
   sops encrypt --filename-override secrets.enc.env --input-type dotenv \
     --output-type dotenv --output secrets.enc.env .env
   sops decrypt secrets.enc.env >/dev/null
   git add secrets.enc.env
   ```

   Keep the private key and plaintext outside Git. Production Compose
   passes the two required keys and the optional Blockscout key.
2. Mount the existing deployment private key read-only into Doco-CD and set
   `SOPS_AGE_KEY_FILE=/run/secrets/sops_age_key` to its container path.
   Give Doco-CD read access to the repository and GHCR image if private.
3. Before migration, confirm the existing volume is `tracker_usdt_monitor_data`
   and back it up. Adjust `name` in `.doco-cd.yml` if the old project has
   another name. Stop the previous bot before cutover to avoid competing
   Telegram pollers. Keep the data volume.
4. After the first successful release, append this entry to Doco-CD's
   [poll configuration](https://doco.cd/latest/Poll-Settings/) and recreate
   its service to load the settings.

   ```yaml
   - url: https://github.com/hostmaster/usdt_monitor_bot.git
     reference: deploy
     interval: 180
   ```

Check `docker compose -p tracker ps` for a healthy `telegram-bot` running
the expected tag. To roll back the code, revert the affected change on main.

## Updating the Bot Manually

To update the bot to a new version:

1. Pull the latest code changes
2. Rebuild the Docker image:

```bash
docker build --build-arg PYTHON_VERSION="$(cat .python-version)" -t ghcr.io/hostmaster/usdt_monitor_bot:local .
```

3. Restart the container:

```bash
docker compose down
docker compose up -d
```

## Troubleshooting

### Database Issues

If you encounter database-related issues, you can reset the database by removing the volume:

```bash
docker compose down -v
```

Then restart the container. A new database will be created automatically.

### API Rate Limits

The bot uses Etherscan as its primary data source. If Etherscan is rate-limited or unavailable, it automatically fails over to Blockscout when configured. A circuit breaker prevents repeated calls to a failing provider. It retries after 300 seconds by default (`FALLBACK_COOLDOWN_SECONDS`).

If you are consistently hitting Etherscan rate limits, consider:
- Increasing `ETHERSCAN_REQUEST_DELAY` (default `0.5s`)
- Upgrading your Etherscan plan
- Setting `BLOCKSCOUT_API_KEY` to enable the hosted fallback

### Container Logs

To view the container logs:

```bash
docker compose logs -f
```

This will show you any errors or issues that might be occurring.

## Security Considerations

- The bot runs as a non-root user (`appuser`) inside the container for security
- API keys are stored in environment variables and not hardcoded
- The database is stored in a Docker volume that persists between container restarts
- Consider using Docker secrets or a secure environment variable management solution for production deployments

## Production Deployment

For production deployments, consider:

1. Setting up monitoring and alerting for the bot's health and performance
2. Implementing backup strategies for the database
3. Using a container orchestration system like Kubernetes for high availability
4. Configuring proper logging and log rotation
5. Setting up proper error monitoring and alerting

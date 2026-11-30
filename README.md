# Atalaya

> [!WARNING]
> This README file was generated using an LLM, and may contain inaccuracies.


Atalaya helps you keep track of the software installed on your Linux servers and
flags versions affected by known vulnerabilities.

Atalaya is an agentless service. This means you don't need to
install any software nor service in the servers. Instead, it uses
a simple SSH connections and a pair of query commands.

Atayalaya compares installed packages with OSV vulnerability reports and highlights
issues listed in the CISA Vulnerabilities catalog.
For advisories with a CVE, it adds an EPSS estimate of the chance of exploitation in the next
30 days.

Atalaya also reads Docker Compose files you choose and lists their services and
image references. However, it does not inspect the software inside container images.

## Getting started

### Docker

You need Docker Compose on the machine running Atalaya and SSH access to the
Linux servers you want to inventory.

```sh
docker compose up --build -d
docker compose exec atalaya python -m app.set_password
```

The second command sets the login password. Nobody can log in until you set it.
Run it again to change the password and close all sessions.

Open [http://localhost:8000](http://localhost:8000). The web interface is
available on the local machine by default. Atalaya creates its SSH key on first
start and saves the key and database between restarts.

### Production

> [!IMPORTANT]
> Atalaya listens only on `127.0.0.1`. Use an SSH tunnel, or an HTTPS reverse
> proxy if you need access from the network. The login does not encrypt the
> connection.

Production hosts use a published image and do not need the source code. Copy
`compose.yml` to the host and create a `.env` file next to it:

```sh
ATALAYA_IMAGE=ghcr.io/aziabatz/atalaya
ATALAYA_VERSION=0.1.0
```

To use GitLab, set `ATALAYA_IMAGE` to the image path shown in the project's
container registry. If the image is private, run `docker login ghcr.io`, or use
your GitLab registry's address, with a token that can only read images. Then
install or update Atalaya:

```sh
docker compose pull
docker compose up -d --no-build
```

On the first installation, set the login password:

```sh
docker compose exec atalaya python -m app.set_password
```

The database and SSH key are kept in Docker volumes. Back them up before updating.

<details>
<summary>Without Docker Compose</summary>

Atalaya needs three containers. These commands create a separate installation
from the Compose one, with its own volumes:

```sh
IMAGE=ghcr.io/aziabatz/atalaya:0.1.0

run_isolated() {
  docker run -d --restart unless-stopped --read-only --tmpfs /tmp \
    --cap-drop ALL --security-opt no-new-privileges "$@"
}

docker network create atalaya
docker network create --internal atalaya-database
run_isolated --name mongo --network atalaya-database --user mongodb \
  -v atalaya-mongo:/data/db mongo:8
run_isolated --name atalaya --network atalaya --network atalaya-database \
  -e MONGO_URL=mongodb://mongo:27017/atalaya -v atalaya-ssh:/data/ssh \
  -p 127.0.0.1:8000:8000 "$IMAGE"
run_isolated --name atalaya-worker --network atalaya --network atalaya-database \
  -e MONGO_URL=mongodb://mongo:27017/atalaya -v atalaya-ssh:/data/ssh \
  "$IMAGE" python -m app.worker
docker exec -it atalaya python -m app.set_password
```

</details>

### Publish an image

GitHub Actions publishes to GitHub's registry (GHCR) and GitLab CI to the
project's GitLab registry. Both run the linter and API tests first, and publish
nothing if they or the build fail:

- A push to `main` publishes `edge`.
- A version tag such as `v0.1.0` publishes `0.1.0` and `latest`.

Push to each service where you want to publish the image:

```sh
git tag v0.1.0
git push origin main v0.1.0
git push gitlab main v0.1.0
```

This assumes `gitlab` is a Git remote for your GitLab project. It needs the
container registry enabled and a runner that can run privileged containers
(Docker-in-Docker). Images are built for `amd64` only. Check their visibility in
each registry.

## Add a server

Open **Targets** in the web app, choose **Add host**, and enter the server's name,
address, and SSH port. Select **Next** and choose how Atalaya will log in.

- **Create the atalaya user (recommended)** — Copy the command from the wizard
  and run it on the server with an account that has `sudo` access. The command
  creates the `atalaya` account and installs its SSH key. Paste the output back
  into the wizard so it can check the server's fingerprint.
- **Use an existing account** — Verify the server's fingerprint and enter the
  username. If the account already trusts Atalaya's key, select **Atalaya's key
  is already authorized**. Otherwise, enter the account's password or a private
  key without a passphrase. Atalaya uses it once to authorize its own key.

Choose **Connect and add**. Atalaya tests the connection, saves the server, and
starts the first scan.

Package inventory is collected on Debian, Ubuntu, Red Hat, Rocky Linux,
AlmaLinux, Alpine, SUSE, and openSUSE hosts. Vulnerability data is downloaded
automatically, and only for the systems of the hosts you add.

The background worker runs daily scans and refreshes vulnerability data on a
schedule. You can change the scan schedule and configure email or webhook alerts
in **Settings**.

## Development

Development uses the same image as production. `compose.dev.yml` adds live
reload and its own data volumes to `compose.yml`. You can also use `make dev`.

Start the web app and API with live reload at
[http://localhost:4200](http://localhost:4200):

```sh
docker compose -f compose.yml -f compose.dev.yml up --build
```

Development has the same login. Set its password once:

```sh
docker compose -f compose.yml -f compose.dev.yml exec atalaya python -m app.set_password
```

Stop the development services with `make dev-down`.
Manual scans are available in **Targets**. For scheduled scans, add
`--profile worker` to the development command to start the optional worker.
The worker has no live reload; restart it after code changes.
Run the command with `--build` after changing API dependencies.
Run `make check` for linting, API tests, and a web build.

See [docs/architecture.md](docs/architecture.md) for implementation details.

## License

[BSD 3-Clause](LICENSE).

> If you fork it, let us know. We might switch!
